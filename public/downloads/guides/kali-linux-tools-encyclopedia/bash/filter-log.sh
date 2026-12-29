#!/usr/bin/env bash

level=${1:-WARN}
case "$level" in
  INFO|WARN|ERROR|DEBUG) ;;
  *)
    printf 'Choose INFO, WARN, ERROR or DEBUG.\n' >&2
    exit 2
    ;;
esac

grep -n "^$level " <<'LOG'
INFO started
WARN retry scheduled
INFO ready
WARN slow response
ERROR sample job stopped
LOG
status=$?

if [[ $status -eq 1 ]]; then
  printf 'No %s entries.\n' "$level"
fi
exit "$status"
