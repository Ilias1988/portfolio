#!/usr/bin/env bash

target=${1:-.}
if [[ ! -d "$target" ]]; then
  printf 'Not a directory: %s\n' "$target" >&2
  exit 2
fi

printf 'Filesystem containing %s\n' "$target"
if ! df -h -- "$target"; then
  printf 'Could not read disk usage.\n' >&2
  exit 1
fi
