#[path = "sshkey-probe/probe.rs"]
mod probe;

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use indicatif_log_bridge::LogWrapper;
use log::{LevelFilter, debug, error, warn};

use sshkey_audit::{Account, Accounts, Groups, Key, Keys, resolve_accounts};

#[derive(Parser)]
#[command(about = "Audit SSH public-key offers against account policy")]
struct Args {
    #[arg(long)]
    keys: PathBuf,
    #[arg(long)]
    accounts: PathBuf,
    #[arg(long)]
    groups: Option<PathBuf>,
    /// Minimum severity to log on stderr (off, error, warn, info, debug, trace).
    #[arg(short = 'v', long = "log-level", default_value = "info")]
    log_level: LevelFilter,
    /// Use this file in place of the per-user known_hosts file.
    #[arg(long)]
    known_hosts: Option<PathBuf>,
    /// Seconds to wait before retrying a suspected rate-limit disconnect.
    #[arg(long, default_value_t = 10)]
    throttle_delay: u64,
}

/// Read and parse an input file, attaching its path to any error.
fn read<T: FromStr<Err = anyhow::Error>>(path: &Path) -> Result<T> {
    let input = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    input
        .parse()
        .with_context(|| format!("parse {}", path.display()))
}

/// Validate the policy, probe every pair, and return the highest applicable exit status.
fn run(args: Args, display: &MultiProgress) -> Result<u8> {
    let keys = read::<Keys>(&args.keys)?;
    let accounts = read::<Accounts>(&args.accounts)?;
    let keys = keys.as_slice();
    let accounts = accounts.as_slice();
    if args.groups.is_none()
        && accounts.iter().any(|account| {
            account
                .references
                .iter()
                .any(|reference| reference.starts_with('@'))
        })
    {
        bail!("--groups is required when an account references a group");
    }
    let groups = args
        .groups
        .as_deref()
        .map(read::<Groups>)
        .transpose()?
        .unwrap_or_default();
    let expected = resolve_accounts(keys, &groups, accounts)?;
    // Validate the full inventory before any worker connects.
    for key in keys {
        probe::PublicKey::import(key)?;
    }

    let mut endpoints = HashMap::<_, Vec<_>>::new();
    for (account, expected) in accounts.iter().zip(&expected) {
        let endpoint = (
            account.host.trim_end_matches('.').to_ascii_lowercase(),
            account.port,
        );
        endpoints
            .entry(endpoint)
            .or_default()
            .push((account, expected));
    }

    let total = keys.len() as u64 * accounts.len() as u64;
    if total == 0 {
        return Ok(0);
    }
    let style = ProgressStyle::with_template(
        "{wide_bar} {pos}/{len} checks · {keys_per_second} keys/s{msg}",
    )?
    .with_key(
        "keys_per_second",
        |state: &indicatif::ProgressState, out: &mut dyn std::fmt::Write| {
            let _ = write!(out, "{:.1}", state.per_sec());
        },
    );
    let progress = display.add(ProgressBar::new(total).with_style(style));
    if !progress.is_hidden() {
        progress.enable_steady_tick(Duration::from_millis(200));
    }
    let known_hosts = args.known_hosts.as_deref();
    let throttle_delay = Duration::from_secs(args.throttle_delay);
    let exit = thread::scope(|scope| {
        let mut workers = Vec::with_capacity(endpoints.len());
        let mut exit = 0;
        for ((host, port), accounts) in endpoints {
            let progress = &progress;
            let worker = thread::Builder::new().spawn_scoped(scope, move || {
                probe_endpoint(keys, accounts, known_hosts, progress, throttle_delay)
            });
            match worker {
                Ok(worker) => workers.push((host, port, worker)),
                Err(err) => {
                    error!("{host}:{port} could not start probe worker: {err}");
                    exit = 2;
                }
            }
        }
        for (host, port, worker) in workers {
            match worker.join() {
                Ok(Ok(code)) => exit = exit.max(code),
                Ok(Err(err)) => {
                    error!("{host}:{port} probe worker failed: {err:#}");
                    exit = 2;
                }
                Err(_) => {
                    error!("{host}:{port} probe worker panicked");
                    exit = 2;
                }
            }
        }
        exit
    });
    if progress.position() == total {
        progress.finish();
    } else {
        progress.abandon_with_message(" · incomplete");
    }
    display.remove(&progress);
    Ok(exit)
}

/// Probe accounts sharing an endpoint serially, keeping libssh keys local to the worker.
fn probe_endpoint(
    keys: &[Key],
    accounts: Vec<(&Account, &BTreeSet<String>)>,
    known_hosts: Option<&Path>,
    progress: &ProgressBar,
    throttle_delay: Duration,
) -> Result<u8> {
    let public_keys = keys
        .iter()
        .map(probe::PublicKey::import)
        .collect::<Result<Vec<_>>>()?;
    Ok(accounts
        .into_iter()
        .map(|(account, expected)| {
            probe_account(
                account,
                expected,
                keys,
                &public_keys,
                known_hosts,
                progress,
                throttle_delay,
            )
        })
        .max()
        .unwrap_or(0))
}

/// Probe one account's keys in inventory order and classify the results.
fn probe_account(
    account: &Account,
    expected: &BTreeSet<String>,
    keys: &[Key],
    public_keys: &[probe::PublicKey],
    known_hosts: Option<&Path>,
    progress: &ProgressBar,
    throttle_delay: Duration,
) -> u8 {
    let mut exit = 0;
    let mut target = format!("{}@{}", account.user, account.host);
    if account.port != 22 {
        target.push_str(&format!(":{}", account.port));
    }
    for (key, public_key) in keys.iter().zip(public_keys) {
        let allowed = expected.contains(&key.id);
        let expected = if allowed { "accepted" } else { "rejected" };
        let pair = format!("{target}\t{:?}\texpected={expected}", key.id);
        debug!("Probing {pair}");
        match probe::offer(account, known_hosts, public_key, throttle_delay) {
            Ok(observed) => {
                let outcome = if observed { "accepted" } else { "rejected" };
                if observed != allowed {
                    exit = exit.max(1);
                    warn!("{pair}\tobserved={outcome} (mismatch)");
                } else {
                    debug!("{pair}\tobserved={outcome}");
                }
            }
            Err(error) => {
                exit = 2;
                error!("{pair}\tobserved=error ({:?})", format!("{error:#}"));
            }
        }
        progress.inc(1);
    }
    exit
}

/// Parse CLI arguments and report fatal errors with their causes.
fn main() -> ExitCode {
    let args = Args::parse();
    let logger = env_logger::Builder::new()
        .target(env_logger::Target::Stderr)
        .filter_level(args.log_level)
        .format_timestamp_millis()
        .format_target(false)
        .build();
    let level = logger.filter();
    let display = MultiProgress::new();
    LogWrapper::new(display.clone(), logger)
        .try_init()
        .expect("logger should be initialized only once");
    log::set_max_level(level);
    match run(args, &display) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            error!("sshkey-probe: {error:#}");
            ExitCode::from(2)
        }
    }
}
