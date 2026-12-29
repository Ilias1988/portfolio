#!/usr/bin/env bash

printf 'Your name? '
if ! IFS= read -r name; then
  printf 'No input received.\n' >&2
  exit 1
fi

if [[ -z "$name" ]]; then
  name=learner
fi
printf 'Welcome, %s!\n' "$name"
