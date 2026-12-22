#!/usr/bin/env bash
# Tests for postgres/bin/run_feed.sh using a stand-in for psql. No database needed.
# ok and bad always succeed, so "test && ok || bad" is a safe if/else here.
# shellcheck disable=SC2015
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
run=$here/bin/run_feed.sh
samples=$here/../samples
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0

ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
expect_code() { if [[ $3 -eq $2 ]]; then ok "$1"; else bad "$1 (exit $3, expected $2)"; fi; }

# Stand-in psql: records arguments, stdin and whether PGPASSWORD was set; answers like iam.*.
cat > "$tmp/fake_psql" <<'F'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_DIR/args.log"
cat >> "$FAKE_DIR/stdin.log"
echo "PGPASSWORD=${PGPASSWORD:-} PGUSER=${PGUSER:-}" >> "$FAKE_DIR/env.log"
if grep -q "job_code=NO_SUCH_JOB" <<< "$*"; then echo "ERROR IA002: unknown job code NO_SUCH_JOB"; exit 0; fi
echo OK
F
chmod +x "$tmp/fake_psql"
PGPASSWORD="fake-$$-$RANDOM"
export FAKE_DIR=$tmp PSQL="$tmp/fake_psql" PGPASSWORD
unset PGUSER

bash "$run" --check "$samples/feed.csv" > /dev/null 2>&1
expect_code "check mode accepts the clean sample feed" 0 $?
[[ ! -e $tmp/args.log ]] && ok "check mode never calls psql" || bad "check mode called psql"

printf 'act,id\n' > "$tmp/badheader.csv"
bash "$run" "$tmp/badheader.csv" > /dev/null 2>&1
expect_code "wrong header stops the run" 2 $?

bash "$run" "$tmp/missing.csv" > /dev/null 2>&1
expect_code "missing feed stops the run" 2 $?

rm -f "$tmp"/*.log
bash "$run" "$samples/feed.csv" > "$tmp/out" 2>&1
expect_code "clean feed applies every line" 0 $?
[[ $(wc -l < "$tmp/args.log") -eq 4 ]] && ok "one psql call per line" || bad "wrong number of calls"
if grep -qF "$PGPASSWORD" "$tmp/args.log"; then bad "password on the command line"; else ok "password never on the command line"; fi
grep -q " -w " "$tmp/args.log" && ok "psql told never to prompt" || bad "psql may prompt"
grep -q "PGUSER=sailpoint_svc" "$tmp/env.log" && ok "PGUSER defaults to sailpoint_svc" || bad "PGUSER default missing"
grep -q "ON_ERROR_STOP=1" "$tmp/args.log" && ok "ON_ERROR_STOP set" || bad "ON_ERROR_STOP missing"
grep -q "iam.terminate_user(:'hr_id', :'run_id')" "$tmp/stdin.log" && ok "values passed as quoted psql variables" || bad "values not passed as variables"
grep -q "iam.end_terminated_sessions(:'run_id')" "$tmp/stdin.log" && ok "a leaver line ends sessions in a second statement" || bad "sessions not ended after the commit"

rm -f "$tmp"/*.log
bash "$run" "$samples/feed_with_errors.csv" > "$tmp/out" 2>&1
expect_code "feed with errors exits 1" 1 $?
[[ $(wc -l < "$tmp/args.log") -eq 2 ]] && ok "only the 2 valid lines reach the database" || bad "invalid lines reached the database"
if grep -q "X'" "$tmp/args.log"; then bad "injection attempt reached psql"; else ok "quote injection rejected before psql"; fi
grep -q "ERROR IA002" "$tmp/out" && ok "function error shown for failed line" || bad "function error not shown"
grep -q "1 ok, 4 failed or rejected" "$tmp/out" && ok "summary counts are right" || bad "summary wrong: $(tail -1 "$tmp/out")"

printf 'action,hr_id,username,job_code\r\nterminate,100202,ALEE,\r\n' > "$tmp/crlf.csv"
bash "$run" --check "$tmp/crlf.csv" > /dev/null 2>&1
expect_code "Windows line endings accepted" 0 $?

echo "$pass passed, $fail failed"
(( fail == 0 ))
