//! Input and policy expansion shared by the audit and future provisioning tools.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::str::FromStr;

use anyhow::{Context, Result, bail};

#[derive(Debug)]
pub struct Key {
    pub algorithm: String,
    pub blob: String,
    pub id: String,
}

#[derive(Debug)]
pub struct Account {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub authorized_keys_path: Option<String>,
    pub references: Vec<String>,
}

#[derive(Debug)]
pub struct Keys(Vec<Key>);

impl Keys {
    /// Borrow the inventory in file order.
    pub fn as_slice(&self) -> &[Key] {
        &self.0
    }
}

#[derive(Debug)]
pub struct Accounts(Vec<Account>);

impl Accounts {
    /// Borrow the accounts in file order.
    pub fn as_slice(&self) -> &[Account] {
        &self.0
    }
}

#[derive(Debug, Default)]
pub struct Groups(HashMap<String, Vec<String>>);

/// Yield nonempty, uncommented records with their original line numbers.
fn records(input: &str) -> impl Iterator<Item = (usize, &str)> {
    input.lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
    })
}

/// Split off the first field while preserving whitespace inside the remaining text.
fn first_field(line: &str) -> (&str, &str) {
    line.split_once(char::is_whitespace)
        .map_or((line, ""), |(field, rest)| (field, rest.trim_start()))
}

impl FromStr for Key {
    type Err = anyhow::Error;

    /// Parse one public key record, using the comment as its ID.
    fn from_str(record: &str) -> Result<Self> {
        let (algorithm, rest) = first_field(record.trim());
        let (blob, id) = first_field(rest);
        if id.is_empty() || blob.is_empty() {
            bail!("expected key algorithm, blob, and ID");
        }
        if id.starts_with('@') {
            bail!("reserved key ID {id:?}");
        }
        Ok(Self {
            algorithm: algorithm.into(),
            blob: blob.into(),
            id: id.into(),
        })
    }
}

impl FromStr for Account {
    type Err = anyhow::Error;

    /// Parse one SSH destination and its policy references, defaulting to port 22.
    fn from_str(record: &str) -> Result<Self> {
        let (target, refs) = first_field(record.trim());
        let (endpoint, suffix) = target
            .split_once(':')
            .map_or((target, None), |(endpoint, path)| (endpoint, Some(path)));
        let (user, host) = endpoint
            .split_once('@')
            .filter(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
            .context("expected user@host[:port][:path]")?;
        let mut port = 22;
        let mut path = suffix;
        if let Some(suffix) = suffix {
            let (first, rest) = suffix
                .split_once(':')
                .map_or((suffix, None), |(first, rest)| (first, Some(rest)));
            if !first.is_empty() && first.bytes().all(|byte| byte.is_ascii_digit()) {
                port = first
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .context("SSH port must be between 1 and 65535")?;
                path = rest;
            }
        }
        if path == Some("") {
            bail!("empty authorized_keys path");
        }
        Ok(Self {
            user: user.into(),
            host: host.into(),
            port,
            authorized_keys_path: path.map(str::to_owned),
            references: refs.split_whitespace().map(str::to_owned).collect(),
        })
    }
}

impl FromStr for Keys {
    type Err = anyhow::Error;

    /// Read the key inventory in file order and reject duplicate keys or IDs.
    fn from_str(input: &str) -> Result<Self> {
        let mut ids = HashSet::new();
        let mut blobs = HashSet::new();
        records(input)
            .map(|(line, record)| {
                let key: Key = record.parse().with_context(|| format!("line {line}"))?;
                if !ids.insert(key.id.clone()) {
                    bail!("line {line}: duplicate key ID {:?}", key.id);
                }
                if !blobs.insert(key.blob.trim_end_matches('=').to_owned()) {
                    bail!("line {line}: duplicate public key");
                }
                Ok(key)
            })
            .collect::<Result<Vec<_>>>()
            .map(Self)
    }
}

impl FromStr for Accounts {
    type Err = anyhow::Error;

    /// Read account records in file order and report the line of any invalid record.
    fn from_str(input: &str) -> Result<Self> {
        records(input)
            .map(|(line, record)| record.parse().with_context(|| format!("line {line}")))
            .collect::<Result<Vec<_>>>()
            .map(Self)
    }
}

impl FromStr for Groups {
    type Err = anyhow::Error;

    /// Read named groups of key IDs and reject duplicate group names.
    fn from_str(input: &str) -> Result<Self> {
        let mut groups = HashMap::new();
        for (line, record) in records(input) {
            let (name, members) = first_field(record);
            if groups
                .insert(
                    name.into(),
                    members.split_whitespace().map(str::to_owned).collect(),
                )
                .is_some()
            {
                bail!("line {line}: duplicate group {name:?}");
            }
        }
        Ok(Self(groups))
    }
}

/// Validate policy references and return the expected key IDs in account order.
pub fn resolve_accounts(
    keys: &[Key],
    groups: &Groups,
    accounts: &[Account],
) -> Result<Vec<BTreeSet<String>>> {
    let ids: HashSet<_> = keys.iter().map(|key| key.id.as_str()).collect();
    for (group, members) in &groups.0 {
        for member in members {
            if !ids.contains(member.as_str()) {
                bail!("group {group:?} refers to unknown key {member:?}");
            }
        }
    }
    accounts
        .iter()
        .map(|account| {
            let mut expected = BTreeSet::new();
            for reference in &account.references {
                if let Some(name) = reference.strip_prefix('@') {
                    let members = groups.0.get(name).with_context(|| {
                        format!(
                            "{}@{} refers to unknown group {reference:?}",
                            account.user, account.host
                        )
                    })?;
                    expected.extend(members.iter().cloned());
                } else if ids.contains(reference.as_str()) {
                    expected.insert(reference.clone());
                } else {
                    bail!(
                        "{}@{} refers to unknown key {reference:?}",
                        account.user,
                        account.host
                    );
                }
            }
            Ok(expected)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Check that direct references and overlapping groups produce a deduplicated policy.
    fn resolves_direct_and_overlapping_groups() {
        let keys = "# keys\nssh-rsa AAA laptop\n\n ssh-ed25519 BBB desktop\n"
            .parse::<Keys>()
            .unwrap();
        let accounts = "# accounts\nadmin@router:/etc/dropbear/authorized_keys  @home @all laptop\nroot@router\n".parse::<Accounts>().unwrap();
        let groups = "home laptop\nall laptop desktop\n"
            .parse::<Groups>()
            .unwrap();
        assert_eq!(
            accounts.as_slice()[0].authorized_keys_path.as_deref(),
            Some("/etc/dropbear/authorized_keys")
        );
        assert_eq!(
            resolve_accounts(keys.as_slice(), &groups, accounts.as_slice()).unwrap(),
            [
                BTreeSet::from(["desktop".into(), "laptop".into()]),
                BTreeSet::new(),
            ]
        );
        assert!(
            resolve_accounts(keys.as_slice(), &Groups::default(), accounts.as_slice()).is_err()
        );
    }

    #[test]
    /// Check port defaults, explicit ports, and compatibility with path suffixes.
    fn parses_per_account_ports_and_legacy_paths() {
        let accounts = "user@host key\nuser@host:2222 key\nuser@host:2200:/etc/keys key\nuser@host:relative:keys key".parse::<Accounts>().unwrap();
        assert_eq!(
            accounts
                .as_slice()
                .iter()
                .map(|account| account.port)
                .collect::<Vec<_>>(),
            [22, 2222, 2200, 22]
        );
        assert_eq!(accounts.as_slice()[1].authorized_keys_path, None);
        assert_eq!(
            accounts.as_slice()[2].authorized_keys_path.as_deref(),
            Some("/etc/keys")
        );
        assert_eq!(
            accounts.as_slice()[3].authorized_keys_path.as_deref(),
            Some("relative:keys")
        );
        for invalid in ["user@host:0", "user@host:65536", "user@host:2222:"] {
            assert!(invalid.parse::<Accounts>().is_err(), "{invalid}");
        }
    }

    #[test]
    /// Check that malformed records and unresolved references fail validation.
    fn rejects_invalid_policy() {
        assert!("ssh-rsa AAA one\nssh-rsa AAA= two".parse::<Keys>().is_err());
        assert!("ssh-rsa AAA one\nssh-rsa BBB one".parse::<Keys>().is_err());
        assert!("ssh-rsa AAA".parse::<Keys>().is_err());
        assert!("router key".parse::<Accounts>().is_err());
        assert!("home one\nhome two".parse::<Groups>().is_err());
        let accounts = "test@localhost unknown".parse::<Accounts>().unwrap();
        assert!(resolve_accounts(&[], &Groups::default(), accounts.as_slice()).is_err());
    }
}
