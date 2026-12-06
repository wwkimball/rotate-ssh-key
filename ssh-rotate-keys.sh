#!/usr/bin/env bash
exec python3 "$(cd "$(dirname "$0")" && pwd)/rotate_ssh_key/client.py" "$@"
