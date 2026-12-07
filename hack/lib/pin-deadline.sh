#!/usr/bin/env bash
# Deadline checks for pins that are known to be behind (B176). Source it.
# Works with GNU and BSD date (only `date +%Y%m%d`); versions compare with
# sort -V. CIGUA_TODAY=YYYYMMDD overrides the date, for testing.

# pin_today prints today as YYYYMMDD.
pin_today() { echo "${CIGUA_TODAY:-$(date +%Y%m%d)}"; }

# version_lt A B: succeeds when A is older than B (a leading v is ignored).
version_lt() {
  local a=${1#v} b=${2#v}
  [ "$a" != "$b" ] && [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n1)" = "$a" ]
}

# pin_deadline_fail DEADLINE(YYYYMMDD) MESSAGE: exits 1 with MESSAGE once the date has passed.
pin_deadline_fail() {
  if [ "$(pin_today)" -gt "$1" ]; then
    echo "FAIL pin deadline $1 passed: $2" >&2
    exit 1
  fi
}
