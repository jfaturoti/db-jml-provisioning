#!/usr/bin/env bash
# Tests for bin/scheduled_feed.sh. Stand-in runners replace the real ones; no database needed.
# ok and bad always succeed, so "test && ok || bad" is a safe if/else here.
# shellcheck disable=SC2015
set -uo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)/bin/scheduled_feed.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
expect_code() { if [[ $3 -eq $2 ]]; then ok "$1"; else bad "$1 (exit $3, expected $2)"; fi; }

# A copy of the repo layout with stand-in runners. Each records which engine ran, the file, and
# the password it was given, then exits by the file's content: FAIL -> 1, BAD -> 2, SLOW -> wait.
repo=$tmp/repo
mkdir -p "$repo/bin" "$repo/postgres/bin"
cp "$src" "$repo/bin/scheduled_feed.sh"
for engine in oracle postgres; do
  target=$repo/bin/run_feed.sh
  [[ $engine == postgres ]] && target=$repo/postgres/bin/run_feed.sh
  cat > "$target" <<F
#!/usr/bin/env bash
echo "$engine \$(basename "\$1") pw=\${PGPASSWORD:-}\${ORA_PASSWORD:-}" >> "$tmp/calls.log"
grep -q SLOW "\$1" && sleep 3
grep -q BAD "\$1" && { echo "feed header must be: ..."; exit 2; }
grep -q FAIL "\$1" && { echo "run x: 1 ok, 1 failed or rejected"; exit 1; }
echo "run x: 2 ok, 0 failed or rejected"
F
done
run() { bash "$repo/bin/scheduled_feed.sh" "$@"; }
fresh() { rm -rf "$tmp/d" "$tmp/calls.log"; mkdir -p "$tmp/d/inbox"; }
feed() { printf 'action,hr_id,username,job_code\n%s\n' "${2:-}" > "$tmp/d/inbox/$1"; touch -d "${3:-10 minutes ago}" "$tmp/d/inbox/$1"; }
count() { find "$tmp/d/$1" -name '*.csv' | wc -l; }

fresh; rmdir "$tmp/d/inbox"
run --engine postgres --dir "$tmp/d" > "$tmp/out" 2>&1
expect_code "empty inbox is a clean run" 0 $?
[[ -d $tmp/d/inbox && -d $tmp/d/done && -d $tmp/d/failed && -d $tmp/d/processing ]] && ok "folders created" || bad "folders missing"

fresh; feed a.csv
run --engine postgres --dir "$tmp/d" > "$tmp/out" 2>&1
expect_code "clean feed exits 0" 0 $?
[[ $(count "done") -eq 1 && $(count inbox) -eq 0 ]] && ok "clean feed moved to done/" || bad "clean feed not in done/"
ls "$tmp/d/done/"*a.csv.log > /dev/null 2>&1 && ok "run log kept next to the feed" || bad "run log missing"
grep -q "^postgres " "$tmp/calls.log" && ok "postgres engine runs the PostgreSQL runner" || bad "wrong runner"

fresh; feed a.csv
run --engine oracle --dir "$tmp/d" > /dev/null 2>&1
grep -q "^oracle " "$tmp/calls.log" && ok "oracle engine runs the Oracle runner" || bad "wrong runner"

fresh; feed good.csv; feed partial.csv FAIL
run --engine postgres --dir "$tmp/d" > "$tmp/out" 2>&1
expect_code "a feed with failed lines makes the run exit 1" 1 $?
[[ $(count "done") -eq 1 && $(count failed) -eq 1 ]] && ok "each feed lands in the right folder" || bad "feeds misfiled"

fresh; feed partial.csv FAIL; feed broken.csv BAD
run --engine postgres --dir "$tmp/d" > /dev/null 2>&1
expect_code "the worst exit code wins" 2 $?

fresh; feed newer.csv "" "5 minutes ago"; feed older.csv "" "20 minutes ago"
run --engine postgres --dir "$tmp/d" > /dev/null 2>&1
[[ $(head -n 1 "$tmp/calls.log") == *older.csv* ]] && ok "oldest feed runs first" || bad "wrong order"

fresh; feed fresh.csv "" "now"
run --engine postgres --dir "$tmp/d" > "$tmp/out" 2>&1
[[ $(count inbox) -eq 1 && ! -e $tmp/calls.log ]] && ok "a file still being written is left alone" || bad "young file was processed"
grep -q "waiting for 60s" "$tmp/out" && ok "skip is logged" || bad "skip not logged"

fresh; feed slow.csv SLOW
run --engine postgres --dir "$tmp/d" > "$tmp/first" 2>&1 &
first=$!
sleep 1
run --engine postgres --dir "$tmp/d" > "$tmp/second" 2>&1
expect_code "an overlapping run exits cleanly" 0 $?
grep -q "another run is still going" "$tmp/second" && ok "overlap is logged" || bad "overlap not logged"
wait "$first"
[[ $(wc -l < "$tmp/calls.log") -eq 1 ]] && ok "the feed ran once, not twice" || bad "feed ran twice"

fresh; feed a.csv
printf 'PGPASSWORD=from-env-file\n' > "$tmp/feed.env"; chmod 644 "$tmp/feed.env"
run --engine postgres --dir "$tmp/d" --env-file "$tmp/feed.env" > "$tmp/out" 2>&1
expect_code "a readable-by-others env file is refused" 2 $?
[[ ! -e $tmp/calls.log ]] && ok "nothing runs with a refused env file" || bad "ran anyway"

chmod 600 "$tmp/feed.env"
run --engine postgres --dir "$tmp/d" --env-file "$tmp/feed.env" > /dev/null 2>&1
grep -q "pw=from-env-file" "$tmp/calls.log" && ok "env file settings reach the runner" || bad "env file not loaded"

fresh; feed a.csv
printf 'PGPASSWORD=x\nPATH=/tmp/evil\n' > "$tmp/bad.env"; chmod 600 "$tmp/bad.env"
run --engine postgres --dir "$tmp/d" --env-file "$tmp/bad.env" > "$tmp/out" 2>&1
expect_code "an env file that sets PATH is refused" 2 $?
# The single quotes are the point: the file must hold a literal $(...) that is never run.
# shellcheck disable=SC2016
printf 'PGPASSWORD=$(touch %s/pwned)\n' "$tmp" > "$tmp/sub.env"; chmod 600 "$tmp/sub.env"
run --engine postgres --dir "$tmp/d" --env-file "$tmp/sub.env" > /dev/null 2>&1
[[ ! -e $tmp/pwned ]] && ok "env file values are never executed" || bad "command in env file ran"

fresh; mkdir -p "$tmp/d/processing"; feed leftover.csv; mv "$tmp/d/inbox/leftover.csv" "$tmp/d/processing/"
run --engine postgres --dir "$tmp/d" > "$tmp/out" 2>&1
grep -q "left in processing/" "$tmp/out" && ok "files stranded by a crash are reported" || bad "stranded file not reported"
[[ $(count processing) -eq 1 ]] && ok "stranded files are not rerun automatically" || bad "stranded file was moved"

fresh; feed a.txt
run --engine postgres --dir "$tmp/d" > /dev/null 2>&1
[[ ! -e $tmp/calls.log ]] && ok "only .csv files are picked up" || bad "non-csv file ran"

run --engine mysql --dir "$tmp/d" > /dev/null 2>&1
expect_code "unknown engine is rejected" 3 $?

echo "$pass passed, $fail failed"
(( fail == 0 ))
