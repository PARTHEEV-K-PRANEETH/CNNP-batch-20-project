#!/bin/bash
directory=$(dirname "$0")
case "$1-$2" in
  9-reassembly|10-estimator|13-vlsm|15-lpm-spf|15-count-infinity)
    python3 -u "$directory/experiments.py" "$@" ;;
  *)
    unshare -Urnm bash "$directory/isolated.sh" "$@" ;;
esac
status=$?
printf '%s\n' "$status" > "$directory/$1-$2.exit"
printf '\nProcess exit status: %s\n' "$status"
exit "$status"
