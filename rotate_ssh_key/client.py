"""Workstation command for rotating personal SSH keys."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Literal, Union, overload

BOOTSTRAP = (
    "import json,sys; a,b,c,d=sys.argv[2].split(); "
    "q=json.load(sys.stdin); q['request'].update(user=sys.argv[1],source=a,address=c,port=d); "
    "g={'__name__':'remote'}; exec(q['source'],g); g['dispatch'](q['request'],q['source'])"
)
TERMINAL = {
    "committed",
    "rolled-back",
    "blocked",
    "recovery-required",
    "cleanup-required",
}

Key = tuple[Path, str, str]
KeySelection = Union[Key, Literal["auto"], None]
TransactionOperation = Literal["start", "status", "new-key", "commit", "abort"]


def log(message: str) -> None:
    """Send progress to stderr so inventory can use stdout."""
    print(message, file=sys.stderr, flush=True)


def fingerprint(path: Path) -> str:
    """Read the fingerprint reported by OpenSSH."""
    return subprocess.check_output(["ssh-keygen", "-lf", str(path)], text=True).split()[
        1
    ]


def public_key(path: Path) -> tuple[str, str]:
    """Validate one public key line and return it with its fingerprint."""
    lines = path.read_text().splitlines()
    if len(lines) != 1 or not re.fullmatch(
        r"[\w@.+-]+ [A-Za-z0-9+/]+=*(?: [^\x00-\x1f]*)?", lines[0]
    ):
        raise ValueError(f"Expected one public key: {path}")
    return lines[0], fingerprint(path)


def identity(path: Path, expected: str, required: bool) -> Path:
    """Find the private identity or use a key loaded in the agent."""
    private = path.with_suffix("") if path.suffix == ".pub" else path
    if private != path and private.is_file() and fingerprint(private) == expected:
        return private
    if required:
        agent = subprocess.run(
            ["ssh-add", "-l"], check=False, capture_output=True, text=True
        )
        if not any(expected in row.split() for row in agent.stdout.splitlines()):
            raise ValueError(
                f"No matching private identity or loaded agent key for {path}"
            )
    return path


class Host:  # pylint: disable=too-many-instance-attributes
    """Coordinate one rotation transaction and track its verified identities."""

    def __init__(
        self, target: str, args: argparse.Namespace, old: Key, new: Key, source: str
    ) -> None:
        self.target = target
        self.user = target.split("@", 1)[0]
        self.args = args
        self.old = old
        self.new = new
        self.source = source
        self.token = uuid.uuid4().hex
        self.preferred = (old, new)
        self.remote_started = False

    def ssh(
        self,
        remote: str,
        key: Key | None = None,
        payload: str | None = None,
        proof: bool = False,
    ) -> tuple[str, str]:
        """Run an isolated SSH command and classify the authentication result."""
        argv = [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "ControlMaster=no",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-p",
            str(self.args.port),
        ]
        if self.args.known_hosts:
            argv += ["-o", f"UserKnownHostsFile={self.args.known_hosts}"]
        key_fp = key[1] if key is not None else None
        if key is not None:
            argv += [
                "-o",
                f"ConnectTimeout={self.args.timeout}",
                "-o",
                "BatchMode=yes",
                "-o",
                "PreferredAuthentications=publickey",
                "-i",
                str(key[0]),
            ]
        else:
            argv += [
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PreferredAuthentications=keyboard-interactive,password",
            ]
        if proof:
            argv += ["-v"]
        try:
            result = subprocess.run(
                argv + [self.target, remote],
                input=payload or "",
                check=False,
                capture_output=True,
                text=True,
                timeout=self.args.timeout if key is not None else None,
            )
        except subprocess.TimeoutExpired:
            log(f"{self.target}: {key_fp or 'password authentication'} timed out")
            return "timeout", ""
        if result.returncode == 0:
            if proof and not any(
                "Server accepts key:" in line and key_fp in line.split()
                for line in result.stderr.splitlines()
            ):
                return "unproven identity", result.stderr
            return "ok", result.stdout
        detail = result.stderr.strip()
        if (
            "Host key verification failed" in detail
            or "REMOTE HOST IDENTIFICATION HAS CHANGED" in detail
        ):
            return "host-key failure", detail
        if result.returncode == 255 and "Permission denied (" in detail:
            if not proof or any(
                "Offering public key:" in line and key_fp in line.split()
                for line in detail.splitlines()
            ):
                return "rejected", detail
        return (
            "transport failure" if result.returncode == 255 else "remote failure"
        ), detail

    def connect(self) -> Key | None:
        """Choose a working identity or allow interactive password recovery."""
        for key in self.preferred:
            status, detail = self.ssh("true", key)
            if status == "ok":
                return key
            log(
                f"{self.target}: {key[1]} {status}"
                + (f": {detail}" if status != "rejected" and detail else "")
            )
            if status == "host-key failure":
                raise RuntimeError(f"{status}: {detail}")
        if not sys.stdin.isatty():
            raise RuntimeError(
                "Both keys failed; password recovery requires an interactive terminal"
            )
        log(
            f"{self.target}: both keys failed. Enter your host login password when SSH prompts."
        )
        return None

    @overload
    def call(
        self, operation: Literal["inventory"], selected: KeySelection = "auto"
    ) -> dict[str, object]: ...

    @overload
    def call(
        self, operation: TransactionOperation, selected: KeySelection = "auto"
    ) -> tuple[str, str]: ...

    def call(
        self,
        operation: TransactionOperation | Literal["inventory"],
        selected: KeySelection = "auto",
    ) -> dict[str, object] | tuple[str, str]:
        """Send an operation and the worker source over SSH."""
        key = self.connect() if selected == "auto" else selected
        remote = (
            "sudo -n -- python3 -c "
            + shlex.quote(BOOTSTRAP)
            + " "
            + shlex.quote(self.user)
            + ' "$SSH_CONNECTION"'
        )
        if self.user == "root":
            remote = remote.removeprefix("sudo -n -- ")
        req = {
            "op": operation,
            "id": self.token,
            "old": self.old[2],
            "new": self.new[2],
            "password_setup": operation == "start" and key is None,
        }
        status, raw = self.ssh(
            remote, key, json.dumps({"request": req, "source": self.source})
        )
        if status != "ok":
            raise RuntimeError(f"{operation}: {status}: {raw}")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError(f"{operation}: expected a JSON object from the worker")
        if operation == "inventory":
            return result
        state, detail = result.get("state"), result.get("detail")
        if not isinstance(state, str) or not isinstance(detail, str):
            raise ValueError(f"{operation}: expected state and detail from the worker")
        return state, detail

    def wait(
        self, expected: str, seconds: float, key: KeySelection = "auto"
    ) -> tuple[str, str]:
        """Poll the worker for the expected or a terminal state."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                state, detail = self.call("status", key)
            except RuntimeError:
                if key == "auto":
                    raise
                key = "auto"
                continue
            if state in TERMINAL or state == expected:
                return state, detail
            time.sleep(0.2)
        raise RuntimeError(f"Timed out waiting for {expected}")

    def wait_for_new_after_password(self) -> tuple[str, str]:
        """Prove the staged key works after password authentication."""
        end = time.monotonic() + 25
        while time.monotonic() < end:
            status, _ = self.ssh("true", self.new, proof=True)
            if status == "ok":
                return self.call("status", self.new)
            time.sleep(2)
        raise RuntimeError("New key did not become available after password setup")

    def rotate(self) -> tuple[str, str]:
        """Stage, verify, revoke, and commit the host transaction."""
        key = self.connect()
        self.remote_started = True
        try:
            initial, detail = self.call("start", key)
        except RuntimeError as err:
            if "sudo:" in str(err) and "remote failure" in str(err):
                return "blocked", str(err)
            raise
        if initial in TERMINAL:
            return initial, detail
        if key is None:
            state, detail = self.wait_for_new_after_password()
            if state in TERMINAL:
                return state, detail
            self.preferred = (self.new, self.old)
        else:
            state, detail = self.wait("verify-new", 25, key)
            if state != "verify-new":
                return state, detail
            status, detail = self.ssh("true", self.new, proof=True)
            if status != "ok":
                raise RuntimeError(f"New-key proof: {status}: {detail}")
            self.preferred = (self.new, self.old)
            self.call("new-key", self.new)
        state, detail = self.wait("verify-revocation", 25, self.new)
        if state != "verify-revocation":
            return state, detail
        new_status, _ = self.ssh("true", self.new, proof=True)
        old_status, _ = self.ssh("true", self.old, proof=True)
        if new_status != "ok" or old_status != "rejected":
            raise RuntimeError(f"Post-reload proof: new={new_status}, old={old_status}")
        self.call("commit", self.new)
        return self.wait("committed", 10, self.new)

    def recover(self, error: BaseException) -> tuple[str, str]:
        """Request rollback and verify the outcome."""
        try:
            self.call("abort")
            state, detail = self.wait("rolled-back", 38)
            return state, f"{error}; {detail}"
        # Preserve the original failure if the recovery attempt also fails.
        except Exception as recovery_error:  # pylint: disable=broad-exception-caught
            return (
                "recovery-required",
                f"{error}; rollback status unavailable: {recovery_error}",
            )


def _split_managed_config(original: str, start: str, end: str) -> tuple[str, set[str]]:
    old_entries = set()
    if start in original:
        before, existing = original.split(start, 1)
        managed, after = existing.split(end, 1)
        old_entries = set(re.findall(r"^Host ([^\n]+)$", managed, re.M))
        original = before + after
    return original, old_entries


def local_config(hosts: list[str], private: Path) -> None:
    """Validate and replace the managed identities for verified hosts."""
    if not hosts:
        return
    if private.suffix == ".pub":
        raise RuntimeError(
            "A matching private key path is required to update client configuration"
        )
    path = Path.home() / ".ssh" / "config"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink():
        raise RuntimeError("SSH config is a symlink")
    original = path.read_text() if path.exists() else ""
    start, end = "# BEGIN ssh-key-rotation\n", "# END ssh-key-rotation\n"
    original, old_entries = _split_managed_config(original, start, end)
    verified = sorted({h.split("@", 1)[1] for h in hosts})
    if old_entries - set(verified):
        raise RuntimeError(
            "Existing managed hosts must be reverified before rewriting their identities"
        )
    value = (
        str(private.resolve())
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("%", "%%")
    )
    content = start + "".join(
        f'Host {host}\n    IdentityFile "{value}"\n' for host in verified
    )
    content += "Host *\n" + end + original
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temp:
        temp.write(content)
    try:
        for host in verified:
            subprocess.run(
                ["ssh", "-F", temp.name, "-G", host],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        if path.exists():
            with tempfile.NamedTemporaryFile(
                mode="w", dir=path.parent, prefix="config.pre-rotation-", delete=False
            ) as backup:
                backup.write(path.read_text())
                log(f"Saved local SSH config backup at {backup.name}")
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def _update_agent(old_public: Path, old_fp: str, new: Key) -> None:
    new_identity, new_fp, _ = new
    loaded = subprocess.run(
        ["ssh-add", "-l"], check=False, capture_output=True, text=True
    ).stdout
    if not any(new_fp in row.split() for row in loaded.splitlines()):
        subprocess.run(["ssh-add", str(new_identity)], check=True)
    loaded = subprocess.check_output(["ssh-add", "-l"], text=True)
    if not any(new_fp in row.split() for row in loaded.splitlines()):
        raise RuntimeError("SSH agent did not confirm the new key")
    if any(old_fp in row.split() for row in loaded.splitlines()):
        subprocess.run(["ssh-add", "-d", str(old_public)], check=True)


def _process_hosts(
    targets: list[str], args: argparse.Namespace, old: Key, new: Key, source: str
) -> tuple[list[str], int]:
    verified = []
    status_code = 0
    for target in targets:
        host = Host(target, args, old, new, source)
        if args.inventory:
            try:
                print(json.dumps({"host": target, **host.call("inventory")}))
            except (RuntimeError, OSError, ValueError) as err:
                log(f"{target}: inventory failed: {err}")
                status_code = 1
            continue
        log(f"{target}: transaction {host.token}")
        try:
            state, detail = host.rotate()
        except (RuntimeError, OSError, ValueError, KeyboardInterrupt) as err:
            state, detail = (
                host.recover(err) if host.remote_started else ("blocked", str(err))
            )
        log(f"{target}: {state}" + (f" ({detail})" if detail else ""))
        if state == "committed":
            verified.append(target)
        else:
            status_code = max(
                status_code,
                3 if state in ("recovery-required", "cleanup-required") else 1,
            )
    return verified, status_code


def _parse_args(prog: str | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Rotate a personal SSH key on listed hosts",
    )
    parser.add_argument(
        "-f",
        type=Path,
        required=True,
        metavar="HOSTS",
        help="file with one user@hostname per line",
    )
    parser.add_argument(
        "-o",
        type=Path,
        required=True,
        metavar="OLD_PUBLIC_KEY",
        help="public key to revoke",
    )
    parser.add_argument(
        "-n",
        type=Path,
        required=True,
        metavar="NEW_PUBLIC_KEY",
        help="public key to authorize",
    )
    parser.add_argument("-p", "--port", type=int, default=22)
    parser.add_argument("-t", "--timeout", type=int, default=7)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "-d",
        "--dry-run",
        action="store_true",
        help="preview the rotation without connecting",
    )
    mode.add_argument(
        "--inventory",
        action="store_true",
        help="read effective configuration and artifact paths",
    )
    parser.add_argument("--known-hosts", type=Path)
    parser.add_argument("--update-ssh-config", action="store_true")
    parser.add_argument("--local-agent", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 1 <= args.timeout <= 30:
        parser.error("Invalid port or timeout (1–30 seconds)")
    return args


def main(prog: str | None = None) -> int:
    """Run the requested operation and return its exit code."""
    args = _parse_args(prog)
    try:
        old_line, old_fp = public_key(args.o)
        new_line, new_fp = public_key(args.n)
        if old_fp == new_fp:
            raise ValueError("Old and new keys are identical")
        targets = list(
            dict.fromkeys(
                line.split("#", 1)[0].strip()
                for line in args.f.read_text().splitlines()
            )
        )
        targets = [target for target in targets if target]
        if args.inventory and (args.update_ssh_config or args.local_agent):
            raise ValueError("Inventory cannot update the workstation")
        if not targets or any(
            not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9_.-]*", target
            )
            for target in targets
        ):
            raise ValueError("Expected a nonempty list of user@hostname targets")
        if args.dry_run:
            for target in targets:
                print(f"{target}: would stage {new_fp}, verify, then revoke {old_fp}")
            return 0
        old = (identity(args.o, old_fp, True), old_fp, old_line)
        new = (identity(args.n, new_fp, True), new_fp, new_line)
        source = Path(__file__).with_name("remote.py").read_text(encoding="utf-8")
        verified, status_code = _process_hosts(targets, args, old, new, source)
        try:
            if args.update_ssh_config:
                local_config(verified, new[0])
            if args.local_agent and len(verified) == len(targets):
                _update_agent(args.o, old_fp, new)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
            log(f"Local finalization: {err}")
            status_code = max(status_code, 2)
        return status_code
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        log(str(err))
        return 2


if __name__ == "__main__":
    sys.exit(main("ssh-rotate-keys.sh"))
