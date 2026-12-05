use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    str::FromStr,
    thread,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::{Args as ClapArgs, Parser, Subcommand};
use log::{LevelFilter, error, info, warn};

use sshkey_audit::{Account, Accounts, Groups, Key, Keys, resolve_accounts};

#[derive(Parser)]
#[command(about = "Read and audit authorized_keys over SSH")]
struct Cli {
    #[command(flatten)]
    args: Args,
    #[command(subcommand)]
    action: Action,
}

#[derive(ClapArgs)]
struct Args {
    #[arg(long)]
    keys: PathBuf,
    #[arg(long)]
    accounts: PathBuf,
    #[arg(long)]
    groups: Option<PathBuf>,
    /// Use an alternate OpenSSH configuration file.
    #[arg(long)]
    ssh_config: Option<PathBuf>,
    /// Allow OpenSSH to prompt for credentials or host-key confirmation.
    #[arg(long)]
    interactive: bool,
    #[arg(short = 'v', long, default_value = "info")]
    log_level: LevelFilter,
}

#[derive(Subcommand)]
enum Action {
    /// Report missing and unexpected keys.
    Check,
    /// Reconcile authorized_keys with the account policy.
    Fix,
}

/// Read an inventory or policy file and include its path in diagnostics.
fn read<T: FromStr<Err = anyhow::Error>>(path: &Path) -> Result<T> {
    fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .parse()
        .with_context(|| format!("parse {}", path.display()))
}

/// Build the OpenSSH invocation using the account's authentication settings.
fn ssh_command(account: &Account, args: &Args) -> Command {
    let mut ssh = Command::new("ssh");
    ssh.args(["-T", "-o", "ClearAllForwardings=yes"]);
    let batch_mode = if args.interactive {
        "BatchMode=no"
    } else {
        "BatchMode=yes"
    };
    ssh.args(["-o", batch_mode]);
    if let Some(config) = &args.ssh_config {
        ssh.arg("-F").arg(config);
    }
    ssh.arg("-p")
        .arg(account.port.to_string())
        .arg("-l")
        .arg(&account.user);
    ssh
}

/// Own the SSH master process and its private socket directory.
struct Master {
    child: Option<Child>,
    directory: PathBuf,
}

impl Master {
    /// Wait for an authenticated control socket or an error from OpenSSH.
    fn start(account: &Account, args: &Args) -> Result<Self> {
        let base = std::env::temp_dir();
        let mut directory = None;
        for index in 0..1024 {
            let path = base.join(format!("ska-{}-{index}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    directory = Some(path);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err).context("create SSH socket directory"),
            }
        }
        let mut master = Self {
            child: None,
            directory: directory.context("could not allocate SSH socket directory")?,
        };
        let mut child = ssh_command(account, args)
            .args([
                "-M",
                "-N",
                "-o",
                "ControlPersist=no",
                "-o",
                "ForkAfterAuthentication=no",
                "-S",
            ])
            .arg(master.directory.join("s"))
            .arg("--")
            .arg(&account.host)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .context("start SSH master")?;
        loop {
            match child.try_wait() {
                Ok(None) => {}
                result => {
                    master.child = Some(child);
                    anyhow::bail!(
                        "SSH master stopped before opening a control socket: {:?}",
                        result?
                    );
                }
            }
            if master.directory.join("s").exists()
                && master
                    .client()
                    .args(["-O", "check", "--", "localhost"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|status| status.success())
            {
                master.child = Some(child);
                return Ok(master);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Build a socket-only client. The failing proxy prevents fresh authentication.
    fn client(&self) -> Command {
        let mut ssh = Command::new("ssh");
        ssh.args([
            "-T",
            "-F",
            "/dev/null",
            "-o",
            "ProxyCommand=/bin/false",
            "-S",
        ])
        .arg(self.directory.join("s"));
        ssh
    }
}

impl Drop for Master {
    /// Reap the master and remove the private socket directory.
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Err(err) = fs::remove_dir_all(&self.directory) {
            warn!(
                "could not remove SSH socket directory {:?}: {err}",
                self.directory
            );
        }
    }
}

/// Quote a literal for the remote POSIX shell.
fn quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// Read a single file through the selected OpenSSH connection.
fn fetch(mut ssh: Command, path: &str) -> Result<Vec<u8>> {
    let output = ssh
        .arg(format!("cat < {}", quote(path)))
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .context("launch OpenSSH client")?;
    ensure!(
        output.status.success(),
        "could not read {path:?} ({})",
        output.status
    );
    Ok(output.stdout)
}

/// Stage a replacement and install it only if the snapshot still matches.
fn replace(master: &Master, path: &str, original: &[u8], replacement: &[u8]) -> Result<()> {
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("./{path}")
    };
    let remote = format!(
        r#"set -eu
target={}
[ -f "$target" ] && [ ! -L "$target" ] || {{ echo 'target must be a regular file' >&2; exit 1; }}
umask 077
stage=$(mktemp -d "${{target%/*}}/.sshkey-audit.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
dd bs=1 count={} of="$stage/original" 2>/dev/null
cp -p "$target" "$stage/replacement"
dd bs=1 count={} of="$stage/replacement" 2>/dev/null
[ "$(wc -c < "$stage/original")" -eq {} ]
[ "$(wc -c < "$stage/replacement")" -eq {} ]
[ -f "$target" ] && [ ! -L "$target" ] && cmp -s "$stage/original" "$target" ||
    {{ echo 'authorized_keys changed since it was read' >&2; exit 1; }}
mv -f "$stage/replacement" "$target"
"#,
        quote(&path),
        original.len(),
        replacement.len(),
        original.len(),
        replacement.len()
    );
    let mut child = master
        .client()
        .args(["--", "localhost", &remote])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .context("start authorized_keys update")?;
    let mut input = child.stdin.take().context("open SSH input pipe")?;
    let sent = input
        .write_all(original)
        .and_then(|()| input.write_all(replacement));
    drop(input);
    let status = child.wait().context("wait for authorized_keys update")?;
    ensure!(status.success(), "could not update {path:?} ({status})");
    sent.context("send authorized_keys update")
}

/// Split the leading options field without treating quoted spaces as separators.
fn first_field(line: &[u8]) -> (&[u8], &[u8]) {
    let mut quoted = false;
    let mut escaped = false;
    for (index, &byte) in line.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && byte.is_ascii_whitespace() {
            return (&line[..index], line[index..].trim_ascii_start());
        }
    }
    (line, &[])
}

/// Read key types, blobs, and comments, allowing non-UTF-8 comments.
type AuthorizedKey<'a> = (usize, &'a str, &'a str, &'a [u8]);

/// Parse the entries in an authorized_keys file.
fn authorized_keys(input: &[u8]) -> Result<Vec<AuthorizedKey<'_>>> {
    let mut entries = Vec::new();
    for (index, line) in input.split(|&byte| byte == b'\n').enumerate() {
        let line_number = index + 1;
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let is_algorithm = |field: &[u8]| {
            [b"ssh-".as_slice(), b"ecdsa-", b"sk-", b"rsa-sha2-"]
                .iter()
                .any(|prefix| field.starts_with(prefix))
                && field
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-@._+".contains(byte))
        };
        let (first, rest) = first_field(line);
        let (algorithm, rest) = if is_algorithm(first) {
            (first, rest)
        } else {
            first_field(rest)
        };
        let (blob, comment) = first_field(rest);
        let blob = str::from_utf8(blob)
            .with_context(|| format!("line {line_number}: invalid key blob"))?;
        let unpadded = blob.trim_end_matches('=');
        ensure!(
            is_algorithm(algorithm)
                && !unpadded.is_empty()
                && unpadded.len() % 4 != 1
                && blob.len() - unpadded.len() <= 2
                && unpadded
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte)),
            "line {line_number}: expected an authorized_keys entry"
        );
        entries.push((line_number, str::from_utf8(algorithm)?, unpadded, comment));
    }
    Ok(entries)
}

/// Compare each readable file against its account policy and aggregate the exit status.
fn run(args: Args, fix: bool) -> Result<u8> {
    let keys: Keys = read(&args.keys)?;
    let accounts: Accounts = read(&args.accounts)?;
    let groups: Groups = args
        .groups
        .as_deref()
        .map(read)
        .transpose()?
        .unwrap_or_default();
    let expected = resolve_accounts(keys.as_slice(), &groups, accounts.as_slice())?;
    let mut exit = 0;
    for (account, expected) in accounts.as_slice().iter().zip(expected) {
        let target = format!("{}@{}:{}", account.user, account.host, account.port);
        let wanted: Vec<_> = keys
            .as_slice()
            .iter()
            .filter(|key| expected.contains(&key.id))
            .collect();
        match audit_account(account, &args, &target, &wanted, fix) {
            Ok(status) => exit = exit.max(status),
            Err(err) => {
                error!("{target}: {err:#}");
                exit = 2;
            }
        }
    }
    Ok(exit)
}

/// Read, compare, and optionally reconcile one account on a single connection.
fn audit_account(
    account: &Account,
    args: &Args,
    target: &str,
    wanted: &[&Key],
    fix: bool,
) -> Result<u8> {
    let path = account
        .authorized_keys_path
        .as_deref()
        .unwrap_or(".ssh/authorized_keys");
    let master = fix.then(|| Master::start(account, args)).transpose()?;
    let mut ssh = match &master {
        Some(master) => master.client(),
        None => ssh_command(account, args),
    };
    ssh.arg("--").arg(if master.is_some() {
        "localhost"
    } else {
        &account.host
    });
    let original = fetch(ssh, path)?;
    let Some(replacement) = reconcile(&original, wanted, target)? else {
        info!("{target}: authorized_keys matches policy");
        return Ok(0);
    };
    match master {
        Some(master) => {
            authorized_keys(&replacement).context("validate replacement")?;
            replace(&master, path, &original, &replacement)?;
            info!("{target}: updated authorized_keys");
            Ok(0)
        }
        None => Ok(1),
    }
}

/// Preserve matching lines and append missing keys in inventory order.
fn reconcile(original: &[u8], wanted: &[&Key], target: &str) -> Result<Option<Vec<u8>>> {
    let entries = authorized_keys(original)?;
    let key_set: HashSet<_> = wanted
        .iter()
        .map(|key| (key.algorithm.as_str(), key.blob.trim_end_matches('=')))
        .collect();
    let observed: HashSet<_> = entries
        .iter()
        .map(|&(_, kind, blob, _)| (kind, blob))
        .collect();
    let mut unexpected = HashSet::new();
    for (line, kind, blob, comment) in entries {
        if !key_set.contains(&(kind, blob)) {
            if comment.is_empty() {
                warn!("{target}: unexpected {kind} key on line {line}");
            } else {
                warn!(
                    "{target}: unexpected {kind} key on line {line} {:?}",
                    String::from_utf8_lossy(comment)
                );
            }
            unexpected.insert(line);
        }
    }
    let missing: Vec<_> = wanted
        .iter()
        .filter(|key| !observed.contains(&(key.algorithm.as_str(), key.blob.trim_end_matches('='))))
        .collect();
    if unexpected.is_empty() && missing.is_empty() {
        return Ok(None);
    }
    let mut replacement = Vec::new();
    for (index, line) in original.split_inclusive(|&byte| byte == b'\n').enumerate() {
        if !unexpected.contains(&(index + 1)) {
            replacement.extend_from_slice(line);
        }
    }
    for key in missing {
        warn!("{target}: missing key {:?}", key.id);
        if !replacement.is_empty() && !replacement.ends_with(b"\n") {
            replacement.push(b'\n');
        }
        writeln!(replacement, "{} {} {}", key.algorithm, key.blob, key.id)?;
    }
    Ok(Some(replacement))
}

/// Initialize stderr logging and return the audit status.
fn main() -> ExitCode {
    let Cli { args, action } = Cli::parse();
    env_logger::Builder::new()
        .target(env_logger::Target::Stderr)
        .filter_level(args.log_level)
        .format_timestamp_millis()
        .format_target(false)
        .init();
    match run(args, matches!(action, Action::Fix)) {
        Ok(status) => ExitCode::from(status),
        Err(err) => {
            error!("sshkey-audit: {err:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_options_duplicates_and_opaque_comments() {
        let entries = authorized_keys(b"# comment\n\ncommand=\"echo \\\"hello world\\\"\" ssh-ed25519 AAA= new comment\nssh-ed25519 AAA\nssh-rsa BBB comment\xff\n").unwrap();
        assert_eq!(
            entries,
            [
                (3, "ssh-ed25519", "AAA", b"new comment".as_slice()),
                (4, "ssh-ed25519", "AAA", b"".as_slice()),
                (5, "ssh-rsa", "BBB", b"comment\xff".as_slice())
            ]
        );
    }

    #[test]
    fn reconciles_membership_without_rewriting_retained_lines() {
        let retained = b"command=\"echo hello world\" ssh-ed25519 AAA= old\n";
        let original = [
            b"# heading\n\n".as_slice(),
            retained,
            b"ssh-rsa CCC comment\n",
        ]
        .concat();
        let allowed: Key = "ssh-ed25519 AAA inventory".parse().unwrap();
        let added: Key = "ssh-rsa BBB new".parse().unwrap();
        let wanted = [&allowed, &added];
        let fixed = reconcile(&original, &wanted, "test").unwrap().unwrap();
        assert_eq!(
            fixed,
            [b"# heading\n\n".as_slice(), retained, b"ssh-rsa BBB new\n"].concat()
        );
        assert!(reconcile(&fixed, &wanted, "test").unwrap().is_none());
        assert_eq!(
            reconcile(&original, &[], "test").unwrap().unwrap(),
            b"# heading\n\n"
        );
    }

    #[test]
    fn distinguishes_empty_and_malformed_files() {
        assert!(authorized_keys(b"\n # empty\n").unwrap().is_empty());
        assert!(authorized_keys(b"ssh-rsa\n").is_err());
        assert!(authorized_keys(b"command=\"unfinished ssh-rsa AAA\n").is_err());
    }
}
