#!/usr/bin/env bash

work=$(mktemp -d /tmp/kali-backup.XXXXXXXX) || exit 1
printf 'Practice folder: %s\n' "$work"
cd -- "$work" || exit 1
mkdir originals restored || exit 1
printf 'First lesson\n' > originals/one.txt || exit 1
printf 'Second lesson\n' > originals/two.txt || exit 1

tar -czf lesson.tar.gz originals || exit 1
tar -xzf lesson.tar.gz -C restored || exit 1

for file in one.txt two.txt; do
  copy="restored/originals/$file"
  if [[ ! -f "$copy" ]]; then
    printf 'Missing copy: %s\n' "$file" >&2
    exit 1
  fi
  cmp -- "originals/$file" "$copy" || exit 1
  printf 'Verified %s\n' "$file"
done
