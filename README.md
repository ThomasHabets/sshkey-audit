# Moved to [github.com/ThomasHabets/sshkey-audit](https://github.com/ThomasHabets/sshkey-audit)

# sshkey-audit

This is not an official Google product.

## Example

```
$ cat keys.txt
# personal keys, since we can have comments.
ssh-rsa AAAAAhuteonhuneo… my-awesome-laptop
ssh-rsa AAAAhtuhsotiesi…  carol@my-desktop

# blah blah comment about work stuff
ssh-rsa AAAAhtuhutnuheo…  corp@work-laptop
ssh-rsa AAAAhtuhuueoueo…  my-manager@their-work-laptop

$ cat groups.txt
# some comments blah
home    my-awesome-laptop carol@my-desktop
work    corp@work-laptop  my-manager@their-work-laptop
laptops my-awesome-laptop corp@work-laptop

$ cat accounts.txt
# Also comments can be in this file
alice@home.local                                  @home
bob@foo.example.com                               @work
carol@my-deskop.lan                               @laptops  carol@my-desktop
irc@my-irc.shell                                  @home @work @laptops
admin@my-router.lan:/etc/dropbear/authorized_keys @home

$ go get github.com/sirupsen/logrus
$ go build sshkey-audit.go
$ ./sshkey-audit --keys=keys.txt --groups=groups.txt --accounts=accounts.txt expand
alice@home.local
  carol@my-desktop
  my-awesome-laptop
bob@foo.example.com
  corp@work-laptop
  my-awesome-laptop
  my-manager@their-work-laptop
carol@my-deskop.lan
  carol@my-desktop
  corp@work-laptop
  my-awesome-laptop
irc@my-irc.shell
  carol@my-desktop
  corp@work-laptop
  my-awesome-laptop
admin@my-router.lan
  carol@my-desktop
  my-awesome-laptop

$ ./sshkey-audit --keys=keys.txt --groups=groups.txt --accounts=accounts.txt check
[… tool logs in to all accounts and checks that this is correct …]

$ ./sshkey-audit --keys=keys.txt --groups=groups.txt --accounts=accounts.txt --add_missing check
[… tool logs in to all accounts and adds any missing keys  …]

$ ./sshkey-audit --keys=keys.txt --groups=groups.txt --accounts=accounts.txt --delete_extra check
[… tool logs in to all accounts and deletes any extraneous keys  …]

$ # the 'fix' command is equal to 'check' with --add_missing and --delete_extra.
```

Adding the `carol@my-desktop` key to allow logging in to
`carol@my-desktop.lan` can sometimes be useful to `ssh localhost`.

## Rust public-key audit

Build with Cargo and the system libssh development package (`libssh-dev`
on Debian), discoverable through `pkg-config`.

```sh
cargo run --manifest-path rust/Cargo.toml -- \
  --keys keys.txt --accounts accounts.txt --groups groups.txt
```

The probe offers every key in the inventory to every account and compares
the server's reply with the account's expected keys. Supply `--groups` when
the accounts file contains `@group` references. An account with no references
expects every key to be rejected. An optional `:path` suffix is parsed for
policy compatibility. The SSH server determines which authorization sources
it uses.

The Rust probe connects on port 22 by default. To set a port for an account,
use `user@host:2222` in `accounts.txt`, or `user@host:2222:/path/to/authorized_keys`
when the entry also includes a path. A digits-only first suffix is treated
as a port. Connection timeouts and suspected throttling disconnects share
a budget of three retries per key–account pair. The probe waits 10 seconds
before retrying a reset-by-peer or disconnected socket. Set
`--throttle-delay SECONDS` to change that wait.
The probe verifies host keys against the standard known-hosts
files. Use `--known-hosts FILE` to select a different per-user trust file.
Each offer is unsigned and ends without opening a channel,
or running a remote command. An accepted offer is one step in SSH
authentication. For older servers, the probe can fall back to an unsigned
`ssh-rsa` offer if libssh blocks the initial offer locally. Host-key
verification still applies. The audit covers the supplied inventory.
Different host and port pairs are probed in parallel. Accounts sharing
a host and port are probed one at a time, with keys offered in file order.
Use consistent hostnames for accounts on the same endpoint.
On an interactive terminal, stderr shows completed key–account checks
and keys checked per second. Retries count toward elapsed time and each
key–account pair advances the bar once, when its result is known.

The probe logs to stderr at `info` by default. Results that match policy
are logged at `debug`, mismatches at `warn`, and failed probes at `error`.
Use `-v debug` (or `--log-level debug`) to also see each probe as it starts.

The exit status is 0 when every response matches policy, 1 when a response
differs from policy, and 2 when input is invalid or any probe is inconclusive.

## Rust authorized_keys audit

```sh
cargo run --manifest-path rust/Cargo.toml --bin sshkey-audit -- \
  --keys keys.txt --accounts accounts.txt --groups groups.txt check
```

The `check` subcommand uses the installed OpenSSH client and its configured
identities, agent, and authentication providers. It runs one remote `cat`
per account without a PTY, so the account must permit command execution.
The default file is `.ssh/authorized_keys` relative to the remote login
directory. An accounts-file path override is used literally.

Use `fix` in place of `check` to reconcile the file. It leaves matching files
untouched, preserves allowed entries and their options, removes unexpected
entries, and appends missing keys. It reads and updates over one authenticated
OpenSSH connection per account. A missing file or a change detected before
replacement is an error. Successful fixes return 0.

The audit defaults to batch mode. Use `--interactive` to allow normal SSH
prompts, `--ssh-config PATH` to select a client config, and `-v debug` to
change the log level. It compares public-key membership in the selected
file, including entries with options. Exit status is 0 for a match, 1 for
missing or unexpected keys, and 2 for invalid input or a failed audit.
