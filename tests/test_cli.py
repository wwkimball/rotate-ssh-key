"""Exercise CLI validation and previews without network access."""

import shutil
import subprocess
from pathlib import Path

import pytest

from rotate_ssh_key import client


@pytest.fixture(name="public_keys")
def generate_public_keys(tmp_path: Path) -> tuple[Path, Path]:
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
    "case",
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
    case: tuple[str, bool, int, str],
) -> None:
    """Check deduplication and rejection of invalid rotation inputs."""
    hosts, same_key, status, message = case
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
    """The checkout or installed package must carry the worker source."""
    worker = Path(client.__file__).with_name("remote.py")
    compile(worker.read_text(encoding="utf-8"), str(worker), "exec")
