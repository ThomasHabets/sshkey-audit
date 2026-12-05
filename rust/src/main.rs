mod probe;

use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use log::{LevelFilter, debug, error, warn};

use sshkey_probe::{Accounts, Groups, Keys, resolve_accounts};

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
}

/// Read and parse an input file, attaching its path to any error.
fn read<T: FromStr<Err = anyhow::Error>>(path: &Path) -> Result<T> {
    let input = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    input
        .parse()
        .with_context(|| format!("parse {}", path.display()))
}

/// Validate the policy, probe every pair, and return the highest applicable exit status.
fn run(args: Args) -> Result<u8> {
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
    let public_keys = keys
        .iter()
        .map(probe::PublicKey::import)
        .collect::<Result<Vec<_>>>()?;

    let mut exit = 0;
    for (account, expected) in accounts.iter().zip(expected) {
        let mut target = format!("{}@{}", account.user, account.host);
        if account.port != 22 {
            target.push_str(&format!(":{}", account.port));
        }
        for (key, public_key) in keys.iter().zip(&public_keys) {
            let allowed = expected.contains(&key.id);
            let expected = if allowed { "accepted" } else { "rejected" };
            let pair = format!("{target}\t{:?}\texpected={expected}", key.id);
            debug!("Probing {pair}");
            match probe::offer(account, args.known_hosts.as_deref(), public_key) {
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
        }
    }
    Ok(exit)
}

/// Parse CLI arguments and report fatal errors with their causes.
fn main() -> ExitCode {
    let args = Args::parse();
    env_logger::Builder::new()
        .target(env_logger::Target::Stderr)
        .filter_level(args.log_level)
        .format_timestamp_millis()
        .format_target(false)
        .init();
    match run(args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            error!("sshkey-probe: {error:#}");
            ExitCode::from(2)
        }
    }
}
