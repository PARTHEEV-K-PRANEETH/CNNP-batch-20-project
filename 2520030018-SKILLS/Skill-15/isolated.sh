#!/bin/bash
set -e
# The caller enters a private user, mount and network namespace. The tmpfs
# keeps named network namespaces separate from the host's /run/netns.
mount -t tmpfs tmpfs /run/netns
exec python3 -u "$(dirname "$0")/experiments.py" "$@"
