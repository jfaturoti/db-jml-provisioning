#!/usr/bin/env bash
# Run joiner/mover/leaver feeds on a schedule (cron or a systemd timer), for either engine.
#
#   scheduled_feed.sh --engine oracle|postgres --dir DIR [--env-file FILE] [--settle SECONDS]
#
# DIR holds four folders, created if missing:
#   inbox/       the identity tool drops feed files here (*.csv)
#   processing/  a file sits here while it runs
#   done/        applied cleanly (exit 0), with its run log
#   failed/      some lines failed or were rejected, or the feed was unusable, with its run log
#
# Each run:
#   * takes a lock, so two runs never overlap (a second run exits 0 and says so)
#   * skips files changed in the last --settle seconds (default 60), in case they are still
#     being written
#   * runs the oldest file first, one file at a time
#   * moves each file to done/ or failed/ with a timestamp, so nothing is applied twice
#     (re-running a feed would be safe anyway: repeated rows come back as no-ops)
#
# Credentials: --env-file names a KEY=VALUE file (PG*, ORA_*, SQLPLUS or PSQL keys only). It is
# parsed, never executed, and refused unless only its owner can read it (chmod 600). For
# PostgreSQL a ~/.pgpass file works too.
#
# Exit codes: 0 every file applied (or nothing to do), 1 at least one file had failed lines,
# 2 a file or the settings were unusable, 3 bad arguments.
set -uo pipefail
umask 077

usage() { echo "usage: $0 --engine oracle|postgres --dir DIR [--env-file FILE] [--settle SECONDS]" >&2; exit 3; }

engine="" dir="" env_file="" settle=60
while (( $# )); do
  case $1 in
    --engine) engine=${2:-}; shift 2 ;;
    --dir) dir=${2:-}; shift 2 ;;
    --env-file) env_file=${2:-}; shift 2 ;;
    --settle) settle=${2:-}; shift 2 ;;
    *) usage ;;
  esac
done
[[ $settle =~ ^[0-9]+$ ]] || usage
[[ -n $dir ]] || usage

here=$(cd "$(dirname "$0")/.." && pwd)
case $engine in
  oracle) runner=$here/bin/run_feed.sh ;;
  postgres) runner=$here/postgres/bin/run_feed.sh ;;
  *) usage ;;
esac

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

# Load KEY=VALUE lines without running them. Only connection settings are accepted.
if [[ -n $env_file ]]; then
  [[ -f $env_file && -r $env_file ]] || { log "cannot read env file $env_file"; exit 2; }
  mode=$(stat -c '%a' "$env_file")
  if [[ ${mode: -2} != 00 ]]; then
    log "refusing $env_file: mode $mode lets other users read it (run chmod 600)"; exit 2
  fi
  lineno=0
  while IFS= read -r line || [[ -n $line ]]; do
    lineno=$((lineno + 1))
    line=${line%$'\r'}
    [[ -z $line || $line == \#* ]] && continue
    if [[ $line =~ ^(PG[A-Z_]*|ORA_[A-Z_]+|SQLPLUS|PSQL)=(.*)$ ]]; then
      export "${BASH_REMATCH[1]}=${BASH_REMATCH[2]}"
    else
      log "refusing $env_file line $lineno: only PG*, ORA_*, SQLPLUS and PSQL settings are allowed"; exit 2
    fi
  done < "$env_file"
fi

for sub in inbox processing "done" failed; do
  mkdir -p "$dir/$sub" || { log "cannot create $dir/$sub"; exit 2; }
done

exec 9>"$dir/.lock" || { log "cannot open lock file $dir/.lock"; exit 2; }
if ! flock -n 9; then
  log "another run is still going; nothing to do"
  exit 0
fi

# Anything left in processing/ means an earlier run stopped part way. Do not guess: report it
# and leave it for a person, then carry on with new files.
shopt -s nullglob
stuck=("$dir"/processing/*.csv)
if (( ${#stuck[@]} )); then
  log "WARNING ${#stuck[@]} file(s) left in processing/ by an earlier run; review them by hand"
fi

now=$(date +%s)
mapfile -t feeds < <(
  for f in "$dir"/inbox/*.csv; do
    printf '%s\t%s\n' "$(stat -c %Y "$f")" "$f"
  done | sort -n | cut -f2-
)

worst=0
ran=0
for feed in "${feeds[@]}"; do
  [[ -f $feed ]] || continue
  age=$(( now - $(stat -c %Y "$feed") ))
  if (( age < settle )); then
    log "skip $(basename "$feed"): changed ${age}s ago, waiting for ${settle}s"
    continue
  fi
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  name="${stamp}-$(basename "$feed")"
  work="$dir/processing/$name"
  mv -- "$feed" "$work" || { log "cannot move $(basename "$feed") to processing/"; worst=2; continue; }

  out="$work.log"
  bash "$runner" "$work" > "$out" 2>&1
  rc=$?
  ran=$((ran + 1))
  if (( rc == 0 )); then dest="done"; else dest=failed; fi
  mv -- "$work" "$out" "$dir/$dest/"
  log "$(basename "$feed") -> $dest/$name (exit $rc): $(tail -n 1 "$dir/$dest/$name.log")"
  (( rc > worst )) && worst=$rc
done

log "run complete: $ran file(s) processed, exit $worst"
exit "$worst"
