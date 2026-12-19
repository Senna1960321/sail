#!/usr/bin/env bash
# Exercise the real skip/exit paths in a scratch registry. Never touch a namespace.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/source
jobs=$tmp/jobs
job=$jobs/sail-5.4-nightly
locks=$jobs/locks
mkdir -p "$tmp/bin" "$root/tools/perf" "$root/scripts/netem" "$locks" "$tmp/cross"
cp "$(dirname "$0")/nightly-host.sh" "$root/tools/perf/"
echo 'echo "$*" >> "$PERF_ROOT/actions"' >"$root/scripts/netem/netns.sh"
cat >"$tmp/config" <<'CONFIG'
SINGBOX=none
NETEM_NS=54
SERVER_NAME=fixture
CONFIG
export PERF_CONFIG=$tmp/config PERF_JOBS=$jobs SAIL_CROSS_DIR=$tmp/cross
export PATH=$tmp/bin:$PATH
for tool in rustc git cargo date; do
  cat >"$tmp/bin/$tool" <<'STUB'
#!/bin/sh
case ${0##*/} in
  date) echo stamp ;;
  rustc) echo 'host: local-test' ;;
  git) echo aabbccdd ;;
  cargo) exit 1 ;;
esac
STUB
  chmod +x "$tmp/bin/$tool"
done

# A second invocation of the timer must not take down the first.
mkdir "$locks/netns-nc54"
echo active >"$locks/netns-nc54/owner"
echo 'kind: measurement' >"$job"
for reason in locked busy; do
  export PERF_ROOT=$tmp/$reason
  mkdir -p "$PERF_ROOT/runs/stamp"
  echo active >"$PERF_ROOT/runs/stamp/status.txt"
  bash "$root/tools/perf/nightly-host.sh"
  grep -qx active "$PERF_ROOT/runs/stamp/status.txt"
  grep -q skipped "$PERF_ROOT"/runs/stamp.*/status.txt
  test ! -f "$PERF_ROOT/actions"
  grep -qx 'kind: measurement' "$job"
  grep -qx active "$locks/netns-nc54/owner"
  echo 'kind: measurement' >"$jobs/other"
done

# Simulate a race at the second mkdir, after the first lock was taken.
rm -r "$locks/netns-nc54" "$jobs/other"
cat >"$tmp/bin/mkdir" <<'STUB'
#!/bin/sh
case $1 in */netns-ns54) exit 1 ;; esac
PATH=${PATH#*:} exec mkdir "$@"
STUB
chmod +x "$tmp/bin/mkdir"
export PERF_ROOT=$tmp/race
bash "$root/tools/perf/nightly-host.sh"
grep -q 'taken as this run claimed it' "$PERF_ROOT"/runs/*/status.txt
test ! -f "$PERF_ROOT/actions"
test ! -e "$locks/netns-nc54"
grep -qx 'kind: measurement' "$job"

# A job that registered itself still unwinds on a build failure.
rm "$tmp/bin/mkdir" "$job"
export PERF_ROOT=$tmp/owner
if bash "$root/tools/perf/nightly-host.sh"; then exit 1; fi
grep -q 'failed: the build' "$PERF_ROOT"/runs/*/status.txt
test ! -e "$job"
grep -qx down "$PERF_ROOT/actions"
test -z "$(ls -A "$locks")"
