# sshkey-audit

<https://github.com/ThomasHabets/sshkey-audit>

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

```

## Public-key probe

This tool can be used to ask a server "would you accept this key" without
actually having access to that key. Just the pubkey.

This can therefore be run by an untrusted audit job.

Build with Cargo and the system libssh development package (`libssh-dev`
on Debian), discoverable through `pkg-config`.

```sh
cargo run --bin sshkey-probe -- \
  --keys keys.txt --accounts accounts.txt --groups groups.txt
```

The probe offers every key in the inventory to every account and compares
the server's reply with the account's expected keys.

## Authorized keys audit

This tool actually logs in to the machine, and reads the `authorized_keys` file.

Subcommand `check` just reports compliance. Subcommand `fix` will update the
file.

```sh
cargo run --bin sshkey-audit -- \
  --keys keys.txt --accounts accounts.txt --groups groups.txt check
```

The tool uses the installed OpenSSH client and its configured identities, agent,
and authentication providers. For `check` it runs one remote `cat` per account
without a PTY, so the account must permit command execution.  The default file
is `.ssh/authorized_keys` relative to the remote login directory. An
accounts-file path override is used literally.

Use `fix` in place of `check` to reconcile the file. It leaves matching files
untouched, preserves allowed entries and their options, removes unexpected
entries, and appends missing keys. It reads and updates over one authenticated
OpenSSH connection per account. A missing file or a change detected before
replacement is an error.

The audit defaults to batch mode. Use `--interactive` to allow normal SSH
prompts and `--ssh-config PATH` to select a custom SSH client config.
