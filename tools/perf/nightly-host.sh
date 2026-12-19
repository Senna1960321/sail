#!/usr/bin/env bash
# Tier B of the performance regression checks (roadmap 5.4), run nightly
# on the shared Linux test host itself, by a timer there: no session
# starts it, and the host holds no credentials.
#
#   tools/perf/nightly-host.sh
#
# It runs from a read-only checkout of master that the host's wrapper has
# just fetched over https, and reads its settings from the file
# $PERF_CONFIG names (the host's, never in the repository):
#
#   PERF_ROOT    where it keeps its state, builds and runs
#   PERF_JOBS    the host's job registry directory
#   SINGBOX      sing-box on the host (server-accept compares against it)
#   PERF_OWNER   who the registry names as running it
#   MEASURE_AT   when the measurement may start, HH:MM UTC (01:05)
#
# Each night:
#  1. Skip, saying why, if a soak, a build, a measurement or anything
#     exclusive is registered, or a lock it needs is held.
#  2. Build master's sail-cli as shipped for Linux, x86_64 musl with
#     mimalloc, in the release profile without LTO (fat LTO does not fit
#     the host's memory): `new`. Kept by commit, so a commit is built once.
#     The musl toolchain is the one scripts/install_cross_toolchain.sh
#     installs, installed beforehand: never in the window, where a slow
#     download would eat the night. Without it, the host's own build,
#     glibc and its allocator, which every summary then says. Builds
#     and the reference are kept per kind, never compared across.
#  3. Measure from MEASURE_AT on cores CLIENT_CPU and SERVER_CPU: `new`
#     against the pinned reference, the calibration night's build,
#     replaced only by hand (`echo <sha> > $PERF_ROOT/reference-<kind>`;
#     removing the file makes the next night a calibration). A night
#     without a reference is the calibration: new against itself, the
#     spread is the noise, and new becomes the reference. One pair a
#     night: a round took 16 minutes (two runs of netem's cells at 5,
#     one of server-accept's at 6, measured on the host), so 4 rounds
#     ended 65 minutes after MEASURE_AT and a calibration's 6 after 100.
#     The desktop and router cells (Trojan) add about 5 minutes a round
#     (an estimate: a quarter of the netem cells again, twice), so 4
#     rounds end about 85 minutes after it and a calibration's 6 about
#     130; the timer's limit must allow the calibration's.
#  4. Write status.txt (ran / skipped: why / failed: why) and, when it ran,
#     summary.json and report-*.md; keep the last KEEP runs.
set -uo pipefail

# shellcheck source=/dev/null
. "${PERF_CONFIG:?the settings file of the host}"
: "${PERF_ROOT:?}" "${PERF_JOBS:?}" "${SINGBOX:?}"
OWNER=${PERF_OWNER:-sail tier B}
MEASURE_AT=${MEASURE_AT:-01:05}
CLIENT_CPU=${CLIENT_CPU:-2}
SERVER_CPU=${SERVER_CPU:-3}
export NETEM_NS=${NETEM_NS:-54} NETEM_NET=${NETEM_NET:-90}
SERVER_NAME=${SERVER_NAME:-pf54} SERVER_NET=${SERVER_NET:-92}
ROUNDS=${ROUNDS:-4}
CALIBRATION_ROUNDS=${CALIBRATION_ROUNDS:-6}
# What each of a bulk transfer's 4 streams carries. At 128 MiB a transfer
# took 0.3 s and 0.12 s of CPU, counted in hundredths: the same build
# against itself differed by 6 to 61% in CPU per GiB. At 2 GiB, 20 to 30 s
# each, by 1 to 4% (measured on the host, 6 runs).
BULK_BYTES=${BULK_BYTES:-2147483648}
MAX_LOAD=${MAX_LOAD:-1.0}
KEEP=${KEEP:-14}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
# A timer's service has no HOME; the cross toolchain and rustup live
# under the user's own.
[ -n "${HOME:-}" ] || HOME=$(getent passwd "$(id -u)" | cut -d: -f6)
export HOME
MUSL_TARGET=x86_64-unknown-linux-musl
musl_ready() {
  local tc
  tc=$(ls -d "${SAIL_CROSS_DIR:-$HOME/.sail-cross}"/musl-*/"$MUSL_TARGET"/bin/"$MUSL_TARGET"-g++ 2>/dev/null | head -1)
  # The checkout's toolchain (rust-toolchain.toml), the one that builds.
  [ -n "$tc" ] && (cd "$SRC" && rustup target list --installed 2>/dev/null) | grep -qx "$MUSL_TARGET"
}
if musl_ready; then
  KIND=musl
  TARGET=$MUSL_TARGET
  PROFILE="x86_64 musl, mimalloc, release profile, lto=false"
else
  KIND=glibc
  # In the checkout, whose rust-toolchain.toml names the Rust: elsewhere
  # rustup may have no default.
  TARGET=$(cd "$SRC" && rustc -vV | sed -n 's/^host: //p')
  PROFILE="x86_64 glibc, no LTO: the host's build and allocator, not the shipped musl/mimalloc binary"
fi
JOB=sail-5.4-nightly
# The standing entry that reserves the window; not a job that blocks.
WINDOW=sail-5.4-nightly-window
LOCKS=("netns-nc$NETEM_NS" "netns-ns$NETEM_NS" "netns-${SERVER_NAME}c" "netns-${SERVER_NAME}s")

STAMP=$(date -u +%Y-%m-%dT%H%MZ)
RUN=$PERF_ROOT/runs/$STAMP
mkdir -p "$PERF_ROOT/runs" "$PERF_ROOT/bin" || exit 1
# Two timer invocations in one minute must not share status, logs or results.
mkdir "$RUN" 2>/dev/null || RUN=$(mktemp -d "$RUN.XXXXXX") || exit 1
exec >>"$RUN/log" 2>&1

status() {
  echo "$STAMP $*" >"$RUN/status.txt"
  echo "status: $*"
}

# The last KEEP runs; older ones go, so the log does not grow unbounded.
ls -1d "$PERF_ROOT"/runs/*/ 2>/dev/null | sort | head -n -"$KEEP" | xargs -r rm -rf

# A run that dies without saying so still says it started.
status "started"
held_locks=()
registered=false
cleanup() {
  # Skips and partial lock acquisitions do not own the active job.
  # Remove our entry before another timer can claim the released locks.
  if [ "$registered" = true ]; then
    NETEM_NS=$NETEM_NS NETEM_NET=$NETEM_NET sh "$SRC/scripts/netem/netns.sh" down >/dev/null 2>&1 || true
    rm -f "$PERF_JOBS/$JOB"
  fi
  if [ "${#held_locks[@]}" -gt 0 ]; then
    for lock in "${held_locks[@]}"; do rm -rf "$PERF_JOBS/locks/$lock"; done
  fi
}
trap cleanup EXIT
trap 'status "failed: stopped (the time limit of the timer, or by hand)"; exit 1' TERM INT

# 1. Anything that needs the host to itself, or that a build or a
# measurement would disturb, registered by another: no run tonight.
others() {
  find "$PERF_JOBS" -maxdepth 1 -type f ! -name README ! -name "$JOB" ! -name "$WINDOW" "$@"
}
busy=$(others -exec grep -l -i -E '^kind: *measurement|exclusive|soak|^mem:.*build' {} + 2>/dev/null || true)
if [ -n "$busy" ]; then
  status "skipped: registered: $(echo "$busy" | xargs -n1 basename | tr '\n' ' ')"
  exit 0
fi
for lock in "${LOCKS[@]}"; do
  if [ -e "$PERF_JOBS/locks/$lock" ]; then
    status "skipped: lock $lock is held by $(cat "$PERF_JOBS/locks/$lock/owner" 2>/dev/null || echo someone)"
    exit 0
  fi
done
for lock in "${LOCKS[@]}"; do
  if mkdir "$PERF_JOBS/locks/$lock" 2>/dev/null; then
    echo "$JOB" >"$PERF_JOBS/locks/$lock/owner"
    held_locks+=("$lock")
  else
    status "skipped: lock $lock was taken as this run claimed it"
    exit 0
  fi
done

register() {
  registered=true
  cat >"$PERF_JOBS/$JOB" <<JOBFILE
owner: $OWNER (5.4 performance regression, tier B, nightly)
kind: $1
what: $2
mem: $3
cores: $4
netns: nc$NETEM_NS/ns$NETEM_NS, ${SERVER_NAME}c/${SERVER_NAME}s; subnets 10.$NETEM_NET-10.$((NETEM_NET + 2)), 10.$SERVER_NET
resources: ${LOCKS[*]}
started: $(date -u '+%Y-%m-%d %H:%M UTC')
expected end: about 02:35 UTC (a calibration: 03:20)
stop: systemctl stop sail-perf-nightly.service (it releases its locks and removes this file)
JOBFILE
}

# 2. The build: exclusive, as a sail build here is.
NEW=$(git -C "$SRC" rev-parse --short=8 HEAD)
register "build, exclusive" "building sail-cli $NEW ($PROFILE)" "3.7G, build" "0-3"
BIN=$PERF_ROOT/bin/$KIND
built() { [ -x "$BIN/$1/sail" ]; }
if ! built "$NEW"; then
  echo "building $NEW"
  build=(cargo build --locked --release -p sail-cli --target "$TARGET")
  [ "$KIND" = musl ] && build=(scripts/cross.sh "$TARGET" build --locked --release -p sail-cli)
  if ! (cd "$SRC" && CARGO_BUILD_JOBS=4 CARGO_PROFILE_RELEASE_LTO=false \
    CARGO_TARGET_DIR="$PERF_ROOT/target" "${build[@]}"); then
    status "failed: the build of $NEW failed (see log); no measurement"
    exit 1
  fi
  mkdir -p "$BIN/$NEW"
  cp "$PERF_ROOT/target/$TARGET/release/sail" "$BIN/$NEW/sail"
fi
# netgen, the load generator, by the hash of its sources.
netgen_hash=$(cd "$SRC/scripts/netem/netgen" && cat ./*.go go.mod go.sum 2>/dev/null | sha256sum | cut -c1-16)
NETGEN=$PERF_ROOT/bin/netgen-$netgen_hash
if [ ! -x "$NETGEN" ]; then
  if ! (cd "$SRC/scripts/netem/netgen" && CGO_ENABLED=0 PATH=/usr/local/go/bin:$PATH go build -o "$NETGEN" .); then
    status "failed: netgen did not build (see log); no measurement"
    exit 1
  fi
fi

# 3. The measurement, from MEASURE_AT, on its cores, with the host quiet.
now=$(date -u +%s)
at=$(date -u -d "today $MEASURE_AT" +%s)
[ "$now" -lt "$at" ] && sleep $((at - now))
register measurement "new $NEW against the reference" "800 MB" "$CLIENT_CPU-$SERVER_CPU (taskset)"
load=$(cut -d' ' -f1 /proc/loadavg)
if awk -v l="$load" -v m="$MAX_LOAD" 'BEGIN { exit !(l > m) }'; then
  status "skipped: load $load above $MAX_LOAD at $MEASURE_AT"
  exit 0
fi

# The reference, or none: a calibration, after which new is it.
REF=$(cat "$PERF_ROOT/reference-$KIND" 2>/dev/null || true)
built "$REF" || REF=
if [ "$REF" = "$NEW" ]; then
  status "skipped: master is still the reference, $REF"
  exit 0
fi
mkdir -p "$RUN/work"
cp -r "$SRC/scripts/netem" "$SRC/scripts/server-accept" "$RUN/work/"

# One comparison: new against `against`, ROUNDS rounds, in turn, then the
# server budget paired by server-accept; btier.py's layout under $1.
compare() {
  local dir=$1 against=$2 rounds=$3
  mkdir -p "$dir"
  for round in $(seq 1 "$rounds"); do
    order="base new"
    [ $((round % 2)) -eq 0 ] && order="new base"
    for which in $order; do
      local sha=$NEW
      [ "$which" = base ] && sha=$against
      (cd "$RUN/work/netem" && python3 run.py --work "$dir/results/$which/r$round" \
        --sail "$BIN/$sha/sail" --netgen "$NETGEN" \
        --protocols direct,trojan --clients sail-mobile,sail-server \
        --only baseline --bulk-bytes "$BULK_BYTES" \
        --cpus "$CLIENT_CPU" --server-cpus "$SERVER_CPU") || return 1
      # The desktop and router budgets, Trojan alone: what a night has room
      # for.
      (cd "$RUN/work/netem" && python3 run.py --work "$dir/results/$which/r$round" \
        --sail "$BIN/$sha/sail" --netgen "$NETGEN" \
        --protocols trojan --clients sail-desktop,sail-router \
        --only baseline --bulk-bytes "$BULK_BYTES" \
        --cpus "$CLIENT_CPU" --server-cpus "$SERVER_CPU") || return 1
    done
  done
  # server-accept takes the TLS servers' certificate from its work
  # directory and makes none: without one its Trojan cells had no server
  # and gave no figures.
  mkdir -p "$dir/results/server"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/results/server/key.pem" \
    -out "$dir/results/server/cert.pem" 2>/dev/null || return 1
  (cd "$RUN/work/server-accept" && python3 run.py --work "$dir/results/server" \
    --sail "$BIN/$NEW/sail" --sail-base "$BIN/$against/sail" \
    --servers sail,sail-base --singbox "$SINGBOX" --netgen "$NETGEN" \
    --protocols ss2022,trojan --shapes idle,bulk --rounds "$rounds" --conns 10000 --rate 1000 \
    --server-cores "$SERVER_CPU" --load-cores "$CLIENT_CPU" --name "$SERVER_NAME" --net "$SERVER_NET") || return 1
}

pairs=()
if [ -z "$REF" ]; then
  compare "$RUN/calibration" "$NEW" "$CALIBRATION_ROUNDS" || { status "failed: calibration (see log)"; exit 1; }
  pairs+=(calibration)
  REF=$NEW
  echo "$REF" >"$PERF_ROOT/reference-$KIND"
else
  compare "$RUN/reference" "$REF" "$ROUNDS" || { status "failed: new against reference (see log)"; exit 1; }
  pairs+=(reference)
fi

# 4. The reports, and what the host was.
verdict=ok
for pair in "${pairs[@]}"; do
  "$SRC/tools/perf/btier.py" "$RUN/$pair" >"$RUN/report-$pair.md" || verdict=regression
done
python3 - "$RUN" "$NEW" "$REF" "$PROFILE" "$verdict" "${pairs[@]}" <<'PY'
import json, subprocess, sys
run, new, ref, profile, verdict, *pairs = sys.argv[1:]
swap = subprocess.run(["swapon", "--show=NAME,SIZE", "--noheadings"], capture_output=True, text=True).stdout.split()
json.dump({
    "new": new, "reference": ref, "build": profile,
    "pairs": pairs, "verdict": verdict,
    "reports": {p: open(f"{run}/report-{p}.md").read() for p in pairs},
    "host": {"swap": swap, "swappiness": open("/proc/sys/vm/swappiness").read().strip()},
}, open(f"{run}/summary.json", "w"), indent=1)
PY
# What it measured needs no more room than its summaries.
rm -rf "$RUN/work"
for pair in "${pairs[@]}"; do
  find "$RUN/$pair" -type f ! -name summary.json -delete
done
status "ran ($KIND): new $NEW, reference $REF; ${pairs[*]}; $verdict"
