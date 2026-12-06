"""Exercise CLI validation and previews without network access."""

import shutil
import subprocess
from pathlib import Path

import pytest

from rotate_ssh_key import client


@pytest.fixture
def public_keys(tmp_path: Path) -> tuple[Path, Path]:
    """Generate disposable input keys with OpenSSH."""
    if shutil.which("ssh-keygen") is None:
        pytest.skip("OpenSSH ssh-keygen is required")
    for name in ("old", "new"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / name)],
            check=True,
        )
    return tmp_path / "old.pub", tmp_path / "new.pub"


@pytest.mark.parametrize(
    ("hosts", "same_key", "status", "message"),
    [
        (
            "deploy@example.com # comment\n\ndeploy@example.com\n",
            False,
            0,
            "would stage",
        ),
        ("invalid-host\n", False, 2, "Expected a nonempty list"),
        ("deploy@example.com\n", True, 2, "Old and new keys are identical"),
    ],
)
def test_dry_run(
    tmp_path: Path,
    public_keys: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    hosts: str,
    same_key: bool,
    status: int,
    message: str,
) -> None:
    hostfile = tmp_path / "hosts"
    hostfile.write_text(hosts)
    old, new = public_keys
    monkeypatch.setattr(
        "sys.argv",
        [
            "rotate-ssh-key",
            "-f",
            str(hostfile),
            "-o",
            str(old),
            "-n",
            str(old if same_key else new),
            "--dry-run",
        ],
    )

    assert client.main() == status
    result = capsys.readouterr()
    assert (result.out + result.err).count(message) == 1


def test_worker_is_next_to_client() -> None:
    worker = Path(client.__file__).with_name("remote.py")
    compile(worker.read_text(), str(worker), "exec")
