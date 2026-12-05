use std::ffi::{CStr, CString, c_long, c_uint, c_void};
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use libssh_rs_sys as ssh;
use log::debug;
use ssh::ssh_options_e::*;

use sshkey_probe::{Account, Key};

pub struct PublicKey(ssh::ssh_key);

impl PublicKey {
    /// Import the inventory entry as a libssh public key for unsigned offers.
    pub fn import(key: &Key) -> Result<Self> {
        let invalid = || format!("invalid or unsupported public key {:?}", key.id);
        let algorithm = CString::new(key.algorithm.as_str()).with_context(invalid)?;
        let blob = CString::new(key.blob.as_str()).with_context(invalid)?;
        // libssh copies the public blob into a newly allocated key on success.
        unsafe {
            let kind = ssh::ssh_key_type_from_name(algorithm.as_ptr());
            if kind == ssh::ssh_keytypes_e_SSH_KEYTYPE_UNKNOWN {
                bail!(invalid());
            }
            let mut raw = null_mut();
            let status = if key.algorithm.ends_with("-cert-v01@openssh.com") {
                ssh::ssh_pki_import_cert_base64(blob.as_ptr(), kind, &mut raw)
            } else {
                ssh::ssh_pki_import_pubkey_base64(blob.as_ptr(), kind, &mut raw)
            };
            if status != 0 || raw.is_null() {
                bail!(invalid());
            }
            let imported = Self(raw);
            if ssh::ssh_key_type(imported.0) != kind {
                bail!(invalid());
            }
            Ok(imported)
        }
    }
}

impl Drop for PublicKey {
    /// Release the imported public-key handle.
    fn drop(&mut self) {
        // This handle is owned by this wrapper.
        unsafe { ssh::ssh_key_free(self.0) }
    }
}

const CONNECTION_RETRIES: u8 = 3;

struct Session(ssh::ssh_session);

impl Session {
    /// Copy the latest libssh diagnostic from the session.
    fn error(&self) -> String {
        // The pointer is owned by libssh and copied before the next call.
        unsafe { CStr::from_ptr(ssh::ssh_get_error(self.0.cast())) }
            .to_string_lossy()
            .into_owned()
    }

    /// Open a connection and verify the server host key before sending any offer.
    fn connect(account: &Account, known_hosts: Option<&Path>) -> Result<Self> {
        let host = CString::new(account.host.as_str())?;
        let user = CString::new(account.user.as_str())?;
        let known_hosts = known_hosts
            .map(|path| CString::new(path.as_os_str().as_encoded_bytes()))
            .transpose()?;
        let port = c_uint::from(account.port);
        let timeout: c_long = 10;
        let process_config = false;
        // Each option points to the C type expected by libssh. Option values are copied.
        unsafe {
            let raw = ssh::ssh_new();
            if raw.is_null() {
                bail!("could not allocate SSH session");
            }
            let session = Self(raw);
            for (option, value) in [
                (
                    SSH_OPTIONS_PROCESS_CONFIG,
                    (&raw const process_config).cast::<c_void>(),
                ),
                (SSH_OPTIONS_HOST, host.as_ptr().cast()),
                (SSH_OPTIONS_USER, user.as_ptr().cast()),
                (SSH_OPTIONS_PORT, (&raw const port).cast()),
                (SSH_OPTIONS_TIMEOUT, (&raw const timeout).cast()),
            ] {
                if ssh::ssh_options_set(raw, option, value) != 0 {
                    bail!(session.error());
                }
            }
            if let Some(path) = &known_hosts
                && ssh::ssh_options_set(raw, SSH_OPTIONS_KNOWNHOSTS, path.as_ptr().cast()) != 0
            {
                bail!(session.error());
            }
            if ssh::ssh_connect(raw) != 0 {
                let error = session.error();
                // libssh reports connection timeouts through its diagnostic string.
                if error.starts_with("Timeout connecting to ") || error == "Connection timed out" {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, error).into());
                }
                if is_throttled(&error) {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, error).into());
                }
                bail!(error);
            }
            let trust = ssh::ssh_session_is_known_server(raw);
            if trust != ssh::ssh_known_hosts_e_SSH_KNOWN_HOSTS_OK {
                bail!("host key verification failed (status {trust})");
            }
            Ok(session)
        }
    }
}

impl Drop for Session {
    /// Disconnect and release the session handle.
    fn drop(&mut self) {
        // The handle remains valid through disconnect and is then freed once.
        unsafe {
            ssh::ssh_disconnect(self.0);
            ssh::ssh_free(self.0);
        }
    }
}

/// Identify libssh disconnect diagnostics that may indicate server throttling.
fn is_throttled(error: &str) -> bool {
    matches!(
        error,
        "Socket error: Connection reset by peer" | "Socket error: disconnected"
    )
}

/// Probe one key with a shared retry budget for timeouts and suspected throttling.
pub fn offer(
    account: &Account,
    known_hosts: Option<&Path>,
    key: &PublicKey,
    throttle_delay: Duration,
) -> Result<bool> {
    for retry in 1..=CONNECTION_RETRIES {
        let result = offer_once(account, known_hosts, key);
        let Some(kind) = result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<io::Error>())
            .map(io::Error::kind)
        else {
            return result;
        };
        match kind {
            io::ErrorKind::TimedOut => debug!(
                "{}@{}:{} connection timed out; retry {retry}/{CONNECTION_RETRIES}",
                account.user, account.host, account.port
            ),
            io::ErrorKind::ConnectionReset => {
                debug!(
                    "{}@{}:{} possible SSH throttling; retry {retry}/{CONNECTION_RETRIES} after {}s",
                    account.user,
                    account.host,
                    account.port,
                    throttle_delay.as_secs()
                );
                thread::sleep(throttle_delay);
            }
            _ => return result,
        }
    }
    offer_once(account, known_hosts, key)
}

/// Send an unsigned offer on a fresh, verified connection.
fn offer_once(account: &Account, known_hosts: Option<&Path>, key: &PublicKey) -> Result<bool> {
    let session = Session::connect(account, known_hosts)?;
    // This sends a public-key query with the signature flag unset.
    let mut status = unsafe { ssh::ssh_userauth_try_publickey(session.0, null(), key.0) };
    let mut error = session.error();
    if status == ssh::ssh_auth_e_SSH_AUTH_DENIED
        && error
            == concat!(
                "The key algorithm 'ssh-rsa' is not allowed to be used by",
                " PUBLICKEY_ACCEPTED_TYPES configuration option"
            )
    {
        // The first query was blocked locally. Permit the legacy algorithm
        // only for this unsigned offer on the already verified connection.
        debug!(
            "{}@{}:{} retrying unsigned RSA offer with ssh-rsa",
            account.user, account.host, account.port
        );
        // libssh copies the NUL-terminated algorithm name into the session.
        unsafe {
            if ssh::ssh_options_set(
                session.0,
                SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES,
                c"ssh-rsa".as_ptr().cast(),
            ) != 0
            {
                bail!("could not enable legacy RSA offer: {}", session.error());
            }
            status = ssh::ssh_userauth_try_publickey(session.0, null(), key.0);
        }
        error = session.error();
    }
    if status == ssh::ssh_auth_e_SSH_AUTH_SUCCESS {
        return Ok(true);
    }
    // libssh also returns DENIED for local algorithm and key-size checks.
    // Only its diagnostic from the server failure packet establishes rejection.
    if status == ssh::ssh_auth_e_SSH_AUTH_DENIED
        && error.starts_with("Access denied for 'publickey'. Authentication that can continue:")
    {
        return Ok(false);
    }
    let message = format!("SSH offer failed (status {status}): {error}");
    if is_throttled(&error) {
        return Err(io::Error::new(io::ErrorKind::ConnectionReset, message).into());
    }
    bail!(message)
}
