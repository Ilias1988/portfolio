#!/usr/bin/env bash

work=$(mktemp -d /tmp/kali-sort.XXXXXXXX) || exit 1
printf 'Practice folder: %s\n' "$work"
cd -- "$work" || exit 1
mkdir notes logs || exit 1

files=('day one.txt' 'day two.txt' 'practice.log')
for file in "${files[@]}"; do
  printf 'Practice file: %s\n' "$file" > "$file" || exit 1
  case "$file" in
    *.txt) folder=notes ;;
    *.log) folder=logs ;;
    *) continue ;;
  esac
  mv -- "$file" "$folder/" || exit 1
  printf 'Moved to %s/%s\n' "$folder" "$file"
done
