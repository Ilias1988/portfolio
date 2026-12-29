#!/usr/bin/env bash

show_field() {
  local label="$1"
  local value="$2"
  printf '%-12s %s\n' "$label" "$value"
}

kernel=$(uname -s) || exit 1
release=$(uname -r) || exit 1
machine=$(uname -m) || exit 1

show_field 'Kernel' "$kernel"
show_field 'Release' "$release"
show_field 'Machine' "$machine"
show_field 'Bash' "$BASH_VERSION"
