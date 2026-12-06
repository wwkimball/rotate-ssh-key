# SSH key rotation

Use `ssh-rotate-keys.sh` to rotate an existing personal key pair on an explicit list of hosts. The host list contains one `user@hostname` per line. Blank lines and comments are allowed.

The workstation needs Python 3.9+, OpenSSH, and matching private identities or unlocked agent keys. The remote implementation requires Linux, Python 3.8+, OpenSSH, and root or noninteractive sudo for its remote worker. It uses `/etc/ssh/sshd_config` and the active `ssh` or `sshd` service. Ensure the host keys have been independently verified and are in the workstation's known-hosts file.

## Installation

From the repository root, create a virtual environment and install the command.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
rotate-ssh-key --help
```

The installed command and the checkout's `./ssh-rotate-keys.sh` launcher accept the same arguments. The launcher needs Python 3.9+ on `PATH`. There are no Python runtime dependencies outside the standard library.

## Usage

Copy `ssh-rotate-docs/servers-example.txt` to `ssh-hosts.txt` and replace the sample targets. Keep real host lists and private keys outside version control. Verify access to a console or separate administrative session before making changes.

```bash
rotate-ssh-key -f ssh-hosts.txt -o ~/.ssh/old.pub -n ~/.ssh/new.pub --dry-run
rotate-ssh-key -f ssh-hosts.txt -o ~/.ssh/old.pub -n ~/.ssh/new.pub --inventory
```

Remove the mode flag to rotate. Use `--known-hosts FILE` for a dedicated trust file, `-p PORT` for a shared nondefault SSH port, and `-t SECONDS` for the bounded key-based attempts. If both identities fail, an interactive terminal can supply the host password directly to SSH.

- `--update-ssh-config` installs a validated managed block for verified hostnames. Hosts previously in the block must be reverified before it can be rewritten.
- `--local-agent` loads the new key and removes the old key only after all listed hosts commit.
- Puppet-owned SSH settings must be managed through the module. Use the inventory output to confirm ownership and identify legacy artifacts before rotation.

## Results

| Exit | Meaning |
| --- | --- |
| 0 | All hosts committed, or the requested preview or inventory succeeded |
| 1 | A host was blocked or rolled back, or a host inventory failed |
| 2 | Invalid input or a workstation operation failed |
| 3 | A host requires recovery or its rollback could not be verified |

The worker holds a host lock and rolls back if the client fails to confirm access within 30 seconds of reload. It stores transaction status under `/var/lib/ssh-key-rotation`. The daemon reads a single revocation file built from per-user source files and preserved historical revocations. Unknown revocation policies or invalid legacy file contents need review.

For development checks and the disposable SSH server test, see [Testing](TESTING_METHODOLOGY.md).
