"""Linux SSH rotation worker, transmitted as source by the client."""

import base64
import fcntl
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path("/var/lib/ssh-key-rotation")
CONFIG = Path("/etc/ssh/sshd_config")
LISTS = CONFIG.parent / "ssh_revocation_keys.d"
REVOKED = LISTS / "revoked_keys"
SSHD = "/usr/sbin/sshd"


def command(*args):
    """Run a bounded host command and return its output."""
    return subprocess.run(
        args, check=True, capture_output=True, text=True, timeout=12
    ).stdout


def atomic(path, data, metadata):
    """Replace a file with the supplied ownership and permissions."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".ssh-rotate-")
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), metadata[0], metadata[1])
            os.fchmod(stream.fileno(), metadata[2])
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


@contextmanager
def as_user(user):
    """Temporarily assume the target identity for account-owned file operations."""
    os.setegid(user.pw_gid)
    os.seteuid(user.pw_uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)


def read_file(path):
    """Read a regular, singly linked file with its ownership and mode."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return b"", None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Unsafe file: {path}")
    return path.read_bytes(), (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))


def directory(path, uid=0, gid=0, mode=0o700, create=True):
    """Validate a directory and create it if requested."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not create:
            return False
        path.mkdir(mode=mode)
        os.chown(path, uid, gid)
        info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError(f"Unsafe directory: {path}")
    return True


def state(tx, status, detail=""):
    """Persist the status returned on the user's next poll."""
    atomic(
        tx / "state",
        json.dumps({"state": status, "detail": detail}).encode(),
        (0, 0, 0o600),
    )


def key_rows(data, blob):
    """Find the authorization or revocation records for a key blob."""
    return [line for line in data.splitlines(keepends=True) if key_match(line, blob)]


def key_match(line, blob):
    """Recognize a blob in a record with optional authorization options."""
    fields = line.split()
    if len(fields) == 1:
        return fields[0] == blob
    if not fields or fields[0].startswith(b"#"):
        return False
    # Options may contain quoted spaces. Inspect only the possible key fields.
    text = line.decode("utf-8", "surrogateescape")
    tokens = shlex.shlex(text, posix=True)
    tokens.whitespace_split = True
    tokens.commenters = ""
    second = ""
    try:
        first, second = next(tokens), next(tokens)
        if not first or not second:
            return False
        raw = base64.b64decode(second, validate=True)
        length = int.from_bytes(raw[:4], "big")
        if length and raw[4 : 4 + length] == os.fsencode(first):
            return os.fsencode(second) == blob
    except (ValueError, StopIteration):
        pass
    try:
        third = next(tokens)
        raw = base64.b64decode(third, validate=True)
        length = int.from_bytes(raw[:4], "big")
        return bool(
            length
            and raw[4 : 4 + length] == os.fsencode(second)
            and os.fsencode(third) == blob
        )
    except (ValueError, StopIteration):
        return False


def append(data, row):
    """Append a record while preserving the line boundary."""
    return data + (b"\n" if data and not data.endswith(b"\n") else b"") + row + b"\n"


def endpoint(req, path=CONFIG):
    """Read the effective daemon configuration for this connection."""
    criteria = (
        f"user={req['user']},host={req['source']},addr={req['source']},"
        f"laddr={req['address']},lport={req['port']}"
    )
    return dict(
        line.split(" ", 1)
        for line in command(SSHD, "-T", "-f", str(path), "-C", criteria).splitlines()
        if " " in line
    )


def reload_service():
    """Reload the active OpenSSH service through its service manager."""
    for service in ("sshd", "ssh"):
        for manager, check, reload in (
            ("systemctl", ("is-active", "--quiet", service), ("reload", service)),
            ("service", (service, "status"), (service, "reload")),
        ):
            if not shutil.which(manager):
                continue
            try:
                command(manager, *check)
            except subprocess.SubprocessError:
                continue
            command(manager, *reload)
            return
    raise RuntimeError("Could not identify the active SSH service")


def checked_config(config, request):
    """Validate a candidate and return its effective settings."""
    fd, temp = tempfile.mkstemp(dir=CONFIG.parent, prefix=".ssh-rotate-config-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(config)
        command(SSHD, "-t", "-f", temp)
        return endpoint(request, Path(temp))
    finally:
        os.unlink(temp)


def revocation_data(path):
    """Read and validate a plain-text revocation list."""
    data, _ = read_file(path)
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith(b"#"):
            continue
        fields = line.split()
        if len(fields) < 2:
            raise ValueError(f"Unrecognized revocation data: {path}")
        raw = base64.b64decode(fields[1], validate=True)
        length = int.from_bytes(raw[:4], "big")
        if raw[4 : 4 + length] != fields[0] or not length:
            raise ValueError(f"Unrecognized revocation data: {path}")
    return data


def wait_marker(tx, marker, seconds):
    """Wait for acknowledgment or raise on abort or timeout."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if (tx / "abort").exists():
            raise RuntimeError("Client aborted")
        if (tx / marker).exists():
            return
        time.sleep(0.15)
    raise TimeoutError(f"Client did not acknowledge {marker}")


def snapshot(tx, paths, user):
    """Save the original files and their metadata for rollback."""
    records = []
    for index, path in enumerate(paths):
        if index == 0:
            with as_user(user):
                data, metadata = read_file(path)
        else:
            data, metadata = read_file(path)
        atomic(tx / str(index), data, (0, 0, 0o600))
        records.append((str(path), metadata))
    atomic(tx / "snapshot", json.dumps(records).encode(), (0, 0, 0o600))


def restore_entry(path, data, metadata):
    """Restore a file or remove it if previously absent."""
    if metadata is None:
        path.unlink(missing_ok=True)
    else:
        atomic(path, data, metadata)


def restore(tx, reload_needed, user):
    """Restore the snapshot and aggregate errors for recovery reporting."""
    errors = []
    records = json.loads((tx / "snapshot").read_text())
    for index, (name, metadata) in reversed(list(enumerate(records))):
        path = Path(name)
        try:
            data = (tx / str(index)).read_bytes()
            if index == 0:
                with as_user(user):
                    restore_entry(path, data, metadata)
            else:
                restore_entry(path, data, metadata)
        except OSError as err:
            errors.append(str(err))
    for name in reversed(json.loads((tx / "created-dirs").read_text())):
        path = Path(name)
        try:
            if path == Path(user.pw_dir) / ".ssh":
                with as_user(user):
                    path.rmdir()
            else:
                path.rmdir()
        except FileNotFoundError:
            pass
        except OSError as err:
            errors.append(str(err))
    if reload_needed:
        try:
            reload_service()
        except (OSError, RuntimeError, subprocess.SubprocessError) as err:
            errors.append(str(err))
    if errors:
        raise RuntimeError("; ".join(errors))


def _prepare_config(config, req):
    managed_paths = {str(REVOKED), str(LISTS / "revoked_keys_*"), "none"}
    baseline = endpoint(req).get("revokedkeys", "none")
    if baseline not in managed_paths:
        raise ValueError(f"Existing effective revocation policy uses {baseline}")
    # Put the managed directive before Includes, which can supply the first value.
    lines = config.splitlines(keepends=True)
    kept = []
    in_match = False
    for line in lines:
        if re.match(rb"^\s*Match\s", line, re.I):
            in_match = True
        found = re.match(rb"^\s*RevokedKeys\s+(\S+)\s*(?:#.*)?$", line, re.I)
        if found and in_match:
            raise ValueError("Existing Match-scoped revocation policy requires review")
        if found:
            value = found[1]
            if value not in (
                b"none",
                os.fsencode(REVOKED),
                os.fsencode(LISTS / "revoked_keys_*"),
            ):
                raise ValueError(
                    "Existing global RevokedKeys is owned outside this tool"
                )
            continue
        kept.append(line)
    candidate = b"RevokedKeys " + os.fsencode(REVOKED) + b"\n" + b"".join(kept)
    effective = checked_config(candidate, req)
    if effective.get("revokedkeys") != str(REVOKED):
        raise ValueError("Effective RevokedKeys is overridden")
    return candidate, effective


def _prepare_revocations(owners, owner_file, old, old_blob, new_blob):
    previous = revocation_data(REVOKED)
    if key_rows(previous, new_blob):
        raise ValueError("New key is already listed as revoked")
    mine = revocation_data(owner_file)
    mine = mine if key_rows(mine, old_blob) else append(mine, old)
    aggregate = previous
    legacy = sorted(
        p
        for p in LISTS.glob("revoked_keys_*")
        if re.fullmatch(
            r"revoked_keys_(?:[0-9]{10}|[0-9]{8}[-_]?[0-9]{6})(?:\.pub)?", p.name
        )
    )
    for path in [*legacy, *sorted(owners.glob("*"))]:
        if path != owner_file:
            data = revocation_data(path)
            if data:
                aggregate = append(aggregate, data.rstrip(b"\n"))
    aggregate = append(aggregate, mine.rstrip(b"\n"))
    aggregate = b"".join(row + b"\n" for row in dict.fromkeys(aggregate.splitlines()))
    if key_rows(aggregate, new_blob):
        raise ValueError("New key is present in revocation data")
    return mine, aggregate, legacy


# Keep the write ordering and rollback boundary in one place.
# pylint: disable-next=too-many-locals,too-many-branches,too-many-statements
def run(tx, req):
    """Apply the rotation under the host lock and roll back on failure."""
    user = pwd.getpwnam(req["user"])
    home = Path(user.pw_dir)
    ssh_dir = home / ".ssh"
    with as_user(user):
        if not directory(home, user.pw_uid, user.pw_gid, create=False):
            raise ValueError("User home does not exist")
        ssh_dir_exists = directory(ssh_dir, user.pw_uid, user.pw_gid, create=False)
    auth = ssh_dir / "authorized_keys"
    old = req["old"].encode()
    new = req["new"].encode()
    old_blob, new_blob = old.split()[1], new.split()[1]
    config, config_meta = read_file(CONFIG)
    if config_meta is None:
        raise ValueError("Missing sshd_config")
    candidate, effective = _prepare_config(config, req)
    auth_locations = effective.get("authorizedkeysfile", "").split()
    if not any(
        location in (".ssh/authorized_keys", "%h/.ssh/authorized_keys", str(auth))
        for location in auth_locations
    ):
        raise ValueError("Default authorized_keys is not effective for this account")
    owners = LISTS / "users"
    created_dirs = [
        str(path) for path in (LISTS, owners) if not directory(path, create=False)
    ]
    if not ssh_dir_exists:
        created_dirs.append(str(ssh_dir))
    owner_file = owners / user.pw_name
    mine, aggregate, legacy = _prepare_revocations(
        owners, owner_file, old, old_blob, new_blob
    )
    with as_user(user):
        original, auth_meta = read_file(auth)
    if auth_meta and auth_meta[0] != user.pw_uid:
        raise ValueError("Unexpected authorized_keys ownership")
    auth_meta = auth_meta or (user.pw_uid, user.pw_gid, 0o600)
    valid_new = any(len(row.split()) > 1 for row in key_rows(original, new_blob))
    pending = original if valid_new else append(original, new)
    final = b"".join(
        row
        for row in pending.splitlines(keepends=True)
        if not key_match(row, old_blob) and row.split() != [new_blob]
    )
    atomic(tx / "created-dirs", json.dumps(created_dirs).encode(), (0, 0, 0o600))
    snapshot(tx, [auth, owner_file, REVOKED, CONFIG, *legacy], user)
    reload_needed = False
    try:
        for path in (LISTS, owners):
            directory(path, mode=0o755)
        if not ssh_dir_exists:
            with as_user(user):
                directory(ssh_dir, user.pw_uid, user.pw_gid)
        if pending != original:
            with as_user(user):
                atomic(auth, pending, auth_meta)
        if not req["password_setup"]:
            state(tx, "verify-new")
            wait_marker(tx, "new-key", 90)
        if candidate != config:
            atomic(tx / "reload-needed", b"", (0, 0, 0o600))
            reload_needed = True
        for path, data, metadata in (
            (owner_file, mine, (0, 0, 0o644)),
            (REVOKED, aggregate, (0, 0, 0o644)),
            (CONFIG, candidate, config_meta),
        ):
            if read_file(path) != (data, metadata):
                atomic(path, data, metadata)
        if reload_needed:
            reload_service()
        state(tx, "verify-revocation")
        wait_marker(tx, "commit", 30)
        # The old authorization remains in place during the rejection probe.
        if final != pending:
            with as_user(user):
                atomic(auth, final, auth_meta)
        for path in legacy:
            path.unlink()
        atomic(tx / "commit-complete", b"", (0, 0, 0o600))
        state(tx, "finalizing")
    except Exception as err:  # pylint: disable=broad-exception-caught
        try:
            restore(tx, reload_needed, user)
        except Exception as restore_error:  # pylint: disable=broad-exception-caught
            state(tx, "recovery-required", f"{err}; restore failed: {restore_error}")
        else:
            state(tx, "rolled-back", str(err))


def cleanup_transaction(tx):
    """Discard recovery files after recording the outcome."""
    for path in tx.iterdir():
        if path.name not in ("state", "worker.log"):
            path.unlink()


def recover_previous(tx, prior):
    """Resolve a transaction left behind by an interrupted worker."""
    if (tx / "commit-complete").exists():
        state(tx, "committed", "Recovered a committed transaction")
        cleanup_transaction(tx)
        return
    if not (tx / "snapshot").exists():
        if prior == "starting":
            return
        raise RuntimeError(f"Missing snapshot for {tx.name}")
    req = json.loads((tx / "request").read_text())
    restore(tx, (tx / "reload-needed").exists(), pwd.getpwnam(req["user"]))
    state(tx, "rolled-back", "Recovered an interrupted transaction")
    cleanup_transaction(tx)


def cleanup_staging(req):
    """Remove recognized legacy staging files for the rotated keys."""
    user = pwd.getpwnam(req["user"])
    home = Path(user.pw_dir)
    with as_user(user):
        for path in sorted(home.glob("ssh-rotate-keys-*")):
            if not re.fullmatch(r"ssh-rotate-keys-[0-9]+-[0-9]+", path.name):
                continue
            try:
                directory(path, user.pw_uid, user.pw_gid, create=False)
                files = list(path.iterdir())
                if not files or any(
                    file.name not in ("old_key", "new_key") for file in files
                ):
                    continue
                for file in files:
                    data, _ = read_file(file)
                    expected = (
                        req["old" if file.name == "old_key" else "new"]
                        .encode()
                        .split()[1]
                    )
                    if not key_rows(data, expected) or len(data.splitlines()) != 1:
                        break
                else:
                    for file in files:
                        file.unlink()
                    path.rmdir()
            except (FileNotFoundError, ValueError):
                continue


def worker(tx, req):
    """Serialize host changes and recover interrupted transactions."""
    try:
        with (ROOT / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for other in ROOT.iterdir():
                if other.is_dir() and other != tx:
                    prior = json.loads((other / "state").read_text())["state"]
                    if prior not in (
                        "committed",
                        "rolled-back",
                        "blocked",
                        "cleanup-required",
                    ):
                        recover_previous(other, prior)
            run(tx, req)
            outcome = json.loads((tx / "state").read_text())["state"]
            if outcome in ("finalizing", "rolled-back"):
                try:
                    if outcome == "finalizing":
                        cleanup_staging(req)
                        state(tx, "committed")
                    cleanup_transaction(tx)
                except OSError as err:
                    state(
                        tx, "cleanup-required", f"{outcome}, but cleanup failed: {err}"
                    )
    except Exception as err:  # pylint: disable=broad-exception-caught
        state(tx, "blocked", str(err))


def inventory(req):
    """Report effective SSH settings and rotation artifacts."""
    user = pwd.getpwnam(req["user"])
    home = Path(user.pw_dir)
    effective = endpoint(req)
    paths = {
        "staging": home.glob("ssh-rotate-keys-*"),
        "config_artifacts": CONFIG.parent.glob("sshd_config.*"),
        "revocation_artifacts": LISTS.glob("*"),
        "authorized_key_artifacts": (home / ".ssh").glob("authorized_keys.*"),
        "transactions": ROOT.glob("*/state"),
    }
    return {
        "puppet_detected": puppet_detected(),
        "effective": {
            key: effective.get(key)
            for key in (
                "authorizedkeysfile",
                "authorizedkeyscommand",
                "revokedkeys",
                "pubkeyauthentication",
            )
        },
        "artifacts": {
            kind: sorted(str(path) for path in entries)
            for kind, entries in paths.items()
        },
    }


def puppet_detected():
    """Check the standard Puppet configuration locations."""
    return any(
        Path(path).exists()
        for path in ("/etc/puppet/puppet.conf", "/etc/puppetlabs/puppet/puppet.conf")
    )


def dispatch(req, source):
    """Handle one operation from the SSH client."""
    if os.geteuid() != 0 or not re.fullmatch(r"[a-f0-9]{32}", req["id"]):
        raise ValueError("Expected root and a transaction ID")
    if req["op"] == "inventory":
        print(json.dumps(inventory(req)))
        return
    if puppet_detected() and req["op"] == "start":
        print(
            json.dumps(
                {
                    "state": "blocked",
                    "detail": "Puppet configuration detected; use the Puppet module",
                }
            )
        )
        return
    directory(ROOT)
    tx = ROOT / req["id"]
    operation = req["op"]
    if operation == "start":
        directory(tx)
        state(tx, "starting")
        atomic(tx / "worker.py", source.encode(), (0, 0, 0o600))
        atomic(tx / "request", json.dumps(req).encode(), (0, 0, 0o600))
        with (tx / "worker.log").open("ab") as log:
            # The worker must keep running after this SSH request exits.
            subprocess.Popen(  # pylint: disable=consider-using-with
                [sys.executable, str(tx / "worker.py"), "worker", str(tx)],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
    current = json.loads((tx / "state").read_text())["state"]
    expected = {"new-key": "verify-new", "commit": "verify-revocation"}
    if expected.get(operation) == current or (
        operation == "abort"
        and current in ("starting", "verify-new", "verify-revocation")
    ):
        atomic(tx / operation, b"", (0, 0, 0o600))
    print((tx / "state").read_text())


def _run_detached_worker():
    tx = Path(sys.argv[2])
    worker(tx, json.loads((tx / "request").read_text()))


if __name__ == "__main__":
    _run_detached_worker()
