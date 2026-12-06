#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
container=""
image="ssh-key-rotation-test:run-$$"
cleanup() {
    result=$?
    if [[ -n "$container" ]]; then
        if [[ "$result" != 0 ]]; then
            docker logs "$container" || true
            docker exec "$container" sh -c 'cat /var/lib/ssh-key-rotation/*/state' || true
        fi
        docker rm -f "$container" >/dev/null
    fi
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

for key in old new host; do
    ssh-keygen -q -t ed25519 -N '' -f "$work/$key"
done
mkdir "$work/context"
cp "$work/old.pub" "$work/host" "$work/context/"
docker build -t "$image" -f - "$work/context" <<'DOCKER'
FROM alpine:3.23
RUN apk add --no-cache openssh-server python3 sudo \
 && adduser -D rotate \
 && echo 'rotate:disposable-test-password' | chpasswd \
 && mkdir -p /run/sshd /home/rotate/.ssh /etc/sudoers.d \
 && printf '%s\n' 'rotate ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/rotate \
 && chmod 440 /etc/sudoers.d/rotate
COPY old.pub /home/rotate/.ssh/authorized_keys
COPY host /etc/ssh/ssh_host_ed25519_key
RUN chmod 600 /etc/ssh/ssh_host_ed25519_key /home/rotate/.ssh/authorized_keys \
 && chown -R rotate:rotate /home/rotate/.ssh \
 && printf '%s\n' 'PidFile /run/sshd.pid' 'HostKey /etc/ssh/ssh_host_ed25519_key' \
    'PasswordAuthentication no' 'AllowUsers rotate' > /etc/ssh/sshd_config \
 && printf '%s\n' '#!/bin/sh' 'case "$2" in status) kill -0 "$(cat /run/sshd.pid)";; reload) if [ -e /run/reload-fails-once ]; then rm /run/reload-fails-once; exit 1; fi; kill -HUP "$(cat /run/sshd.pid)";; *) exit 1;; esac' > /usr/local/bin/service \
 && chmod 755 /usr/local/bin/service
CMD ["/usr/sbin/sshd", "-D", "-e"]
DOCKER

container=$(docker run --rm -d -p 127.0.0.1::22 "$image")
port=$(docker port "$container" 22/tcp)
port=${port##*:}
printf '[127.0.0.1]:%s %s\n' "$port" "$(cat "$work/host.pub")" > "$work/known_hosts"
printf 'rotate@127.0.0.1\n' > "$work/hosts"
ssh_test() {
    ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$work/known_hosts" -i "$work/$1" -p "$port" rotate@127.0.0.1 true
}
rotate() {
    ./ssh-rotate-keys.sh -f "$work/hosts" -o "$work/old.pub" -n "$work/new.pub" \
        -p "$port" --known-hosts "$work/known_hosts" "$@"
}
for attempt in {1..10}; do
    if ssh_test old 2>/dev/null; then break; fi
    sleep 1
done
ssh_test old
rotate -d
# Stage the real transaction and disappear after reload without acknowledging it.
PYTHONDONTWRITEBYTECODE=1 python3 - "$work" "$port" <<'PYTEST'
from pathlib import Path
from types import SimpleNamespace
import sys

from rotate_ssh_key import client
work = Path(sys.argv[1])
args = SimpleNamespace(port=int(sys.argv[2]), timeout=7, known_hosts=work / "known_hosts")
keys = []
for name in ("old", "new"):
    line, fingerprint = client.public_key(work / (name + ".pub"))
    keys.append((work / name, fingerprint, line))
host = client.Host("rotate@127.0.0.1", args, *keys, Path("rotate_ssh_key/remote.py").read_text())
host.call("start", host.old)
assert host.wait("verify-new", 10, host.old)[0] == "verify-new"
assert host.ssh("true", host.new, proof=True)[0] == "ok"
host.call("new-key", host.new)
assert host.wait("verify-revocation", 10, host.new)[0] == "verify-revocation"
(work / "transaction").write_text(host.token)
PYTEST
transaction=$(cat "$work/transaction")
for attempt in {1..40}; do
    if docker exec "$container" grep -q rolled-back "/var/lib/ssh-key-rotation/$transaction/state"; then break; fi
    sleep 1
done
docker exec "$container" grep -q rolled-back "/var/lib/ssh-key-rotation/$transaction/state"
ssh_test old
docker exec "$container" sh -ec 'test "$(wc -l < /home/rotate/.ssh/authorized_keys)" -eq 1; test ! -e /etc/ssh/ssh_revocation_keys.d/revoked_keys; ! grep -q RevokedKeys /etc/ssh/sshd_config'
docker exec "$container" touch /run/reload-fails-once
if rotate; then
    echo 'Reload failure reported success' >&2
    exit 1
else
    test "$?" -eq 1
fi
ssh_test old
docker exec "$container" sh -ec 'test ! -e /etc/ssh/ssh_revocation_keys.d/revoked_keys; ! grep -q RevokedKeys /etc/ssh/sshd_config'
docker exec -i "$container" sh -ec 'mkdir -p /etc/ssh/ssh_revocation_keys.d; tee /etc/ssh/ssh_revocation_keys.d/revoked_keys_20261130-001122 > /etc/ssh/ssh_revocation_keys.d/revoked_keys_1796021519' < "$work/old.pub"
awk '{print $2}' "$work/old.pub" | docker exec -i "$container" sh -ec 'cat >> /home/rotate/.ssh/authorized_keys'
docker exec -i "$container" sh -ec '
    mkdir /home/rotate/ssh-rotate-keys-42-123
    cat > /home/rotate/ssh-rotate-keys-42-123/old_key
    chown -R rotate:rotate /home/rotate/ssh-rotate-keys-42-123
' < "$work/old.pub"
rotate --inventory
rotate
ssh_test new
rotate
if ssh_test old; then
    echo 'Old key still works' >&2
    exit 1
fi
docker exec "$container" sh -ec 'test "$(wc -l < /home/rotate/.ssh/authorized_keys)" -eq 1; test -s /etc/ssh/ssh_revocation_keys.d/users/rotate; test ! -e /etc/ssh/ssh_revocation_keys.d/revoked_keys_20261130-001122; test ! -e /etc/ssh/ssh_revocation_keys.d/revoked_keys_1796021519; test ! -e /home/rotate/ssh-rotate-keys-42-123'
printf '%s\n' 'Disconnect rollback, failed reload, artifact recovery, rotation, and rerun passed'

docker exec "$container" sh -ec '
    sed -i "s|^RevokedKeys .*|RevokedKeys /etc/ssh/ssh_revocation_keys.d/revoked_keys_*|; s/^PasswordAuthentication no/PasswordAuthentication yes/" /etc/ssh/sshd_config
    service sshd reload
'
sleep 1
python3 - "$work" "$port" <<'PYTEST'
import os
import pty
import select
import signal
import sys
import time
from pathlib import Path

work = Path(sys.argv[1])
pid, terminal = pty.fork()
if pid == 0:
    os.execv("./ssh-rotate-keys.sh", [
        "./ssh-rotate-keys.sh", "-f", str(work / "hosts"), "-o", str(work / "old.pub"),
        "-n", str(work / "new.pub"), "-p", sys.argv[2], "--known-hosts", str(work / "known_hosts"),
    ])

output = b""
prompted = False
deadline = time.monotonic() + 55
while time.monotonic() < deadline:
    if not select.select([terminal], [], [], 0.5)[0]:
        continue
    try:
        chunk = os.read(terminal, 4096)
    except OSError:
        break
    if not chunk:
        break
    output += chunk
    if not prompted and b"'s password:" in output:
        os.write(terminal, b"disposable-test-password\n")
        prompted = True
else:
    os.kill(pid, signal.SIGKILL)
os.close(terminal)
_, status = os.waitpid(pid, 0)
print(output.decode(errors="replace"))
assert prompted and status == 0 and b": committed" in output
PYTEST
ssh_test new
printf '%s\n' 'Interactive password recovery passed'
