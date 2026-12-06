# SSH rotation testing

## Local checks

Use Python 3.10 or later for the development tools, along with Bash, OpenSSH, and Node.js for Pyright. From the repository root, run the following commands.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
scripts/quality check
scripts/quality package
scripts/quality audit
```

- `scripts/quality check` runs Ruff lint and format checks, Pylint, mypy, Pyright, PyMarkdown, Bash syntax checks, pytest with branch coverage, and `pip check`. Run `ruff check --fix .` and `ruff format .` from the activated environment to apply automatic Python fixes.
- `scripts/quality package` builds a wheel and source archive in `dist/` and checks their metadata and README with Twine.
- `scripts/quality audit` checks installed dependencies against the Python advisory service and requires network access.
- Run `pre-commit install` to run lint checks before each commit.

For VS Code, open this repository as a workspace folder and select `.venv/bin/python` with **Python: Select Interpreter**. Pylance uses the same `pyproject.toml` checks as Pyright.

## SSH integration test

Run `scripts/quality integration` with a reachable Docker daemon, Python 3, and OpenSSH. The test builds a disposable Alpine SSH server and publishes its port only on loopback. It generates dedicated client and host keys for the run.

The suite exercises the shell entry point, verifies a real daemon reload, and checks the new and old identities separately. It tests missing acknowledgment, reload failure, rollback, a malformed old-key line, timestamped revocation data, abandoned staging files, a rerun, and interactive password recovery from a broken revocation glob. The fixture cleans up its container, image tag, and temporary key files.

Run acceptance tests against disposable hosts. Inventory and independently verify each live host before authorizing a live rotation.
