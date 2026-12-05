use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    str::FromStr,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use log::{LevelFilter, error, info, warn};

use sshkey_probe::{Account, Accounts, Groups, Keys, resolve_accounts};

#[derive(Parser)]
#[command(about = "Read and audit authorized_keys over SSH")]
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

/// Read an inventory or policy file and include its path in diagnostics.
fn read<T: FromStr<Err = anyhow::Error>>(path: &Path) -> Result<T> {
    fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .parse()
        .with_context(|| format!("parse {}", path.display()))
}

/// Read a single file through the account's OpenSSH connection.
fn fetch(account: &Account, args: &Args) -> Result<Vec<u8>> {
    let path = account
        .authorized_keys_path
        .as_deref()
        .unwrap_or(".ssh/authorized_keys");
    // The remote shell interprets this string. Single-quote the path, using
    // an escaped literal quote between quoted segments for each apostrophe.
    let remote = format!("cat < '{}'", path.replace('\'', "'\\''"));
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
    let output = ssh
        .arg("-p")
        .arg(account.port.to_string())
        .arg("-l")
        .arg(&account.user)
        .arg("--")
        .arg(&account.host)
        .arg(remote)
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
fn run(args: Args) -> Result<u8> {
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
        let file = match fetch(account, &args) {
            Ok(file) => file,
            Err(err) => {
                error!("{target}: {err:#}");
                exit = 2;
                continue;
            }
        };
        let entries = match authorized_keys(&file) {
            Ok(entries) => entries,
            Err(err) => {
                error!("{target}: {err:#}");
                exit = 2;
                continue;
            }
        };
        let wanted: Vec<_> = keys
            .as_slice()
            .iter()
            .filter(|key| expected.contains(&key.id))
            .collect();
        let key_set: HashSet<_> = wanted
            .iter()
            .map(|key| (key.algorithm.as_str(), key.blob.trim_end_matches('=')))
            .collect();
        let observed: HashSet<_> = entries
            .iter()
            .map(|&(_, algorithm, blob, _)| (algorithm, blob))
            .collect();
        let mut mismatch = false;
        for key in wanted {
            if !observed.contains(&(key.algorithm.as_str(), key.blob.trim_end_matches('='))) {
                warn!("{target}: missing key {:?}", key.id);
                mismatch = true;
            }
        }
        for (line, algorithm, blob, comment) in entries {
            if !key_set.contains(&(algorithm, blob)) {
                if comment.is_empty() {
                    warn!("{target}: unexpected {algorithm} key on line {line}");
                } else {
                    warn!(
                        "{target}: unexpected {algorithm} key on line {line} {:?}",
                        String::from_utf8_lossy(comment)
                    );
                }
                mismatch = true;
            }
        }
        if mismatch {
            exit = exit.max(1);
        } else {
            info!("{target}: authorized_keys matches policy");
        }
    }
    Ok(exit)
}

/// Initialize stderr logging and return the audit status.
fn main() -> ExitCode {
    let args = Args::parse();
    env_logger::Builder::new()
        .target(env_logger::Target::Stderr)
        .filter_level(args.log_level)
        .format_timestamp_millis()
        .format_target(false)
        .init();
    match run(args) {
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
    fn distinguishes_empty_and_malformed_files() {
        assert!(authorized_keys(b"\n # empty\n").unwrap().is_empty());
        assert!(authorized_keys(b"ssh-rsa\n").is_err());
        assert!(authorized_keys(b"command=\"unfinished ssh-rsa AAA\n").is_err());
    }
}
