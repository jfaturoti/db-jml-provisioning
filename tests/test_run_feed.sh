#!/usr/bin/env bash
# Tests for bin/run_feed.sh using a stand-in for SQL*Plus. No database needed.
# ok and bad always succeed, so "test && ok || bad" is a safe if/else here.
# shellcheck disable=SC2015,SC2181
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
run=$here/bin/run_feed.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0

ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
expect_code() { # name expected actual
  if [[ $3 -eq $2 ]]; then ok "$1"; else bad "$1 (exit $3, expected $2)"; fi
}

# Stand-in SQL*Plus: records its arguments and stdin, fails when a call names NO_SUCH_JOB.
cat > "$tmp/fake_sqlplus" <<'F'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_DIR/args.log"
input=$(cat)
printf '%s\n---\n' "$input" >> "$FAKE_DIR/stdin.log"
if grep -q NO_SUCH_JOB <<< "$input"; then
  echo "ORA-20002: unknown job code NO_SUCH_JOB"
  exit 1
fi
exit 0
F
chmod +x "$tmp/fake_sqlplus"
export FAKE_DIR=$tmp SQLPLUS="$tmp/fake_sqlplus" ORA_CONNECT=//localhost:1521/FREEPDB1
ORA_PASSWORD="fake-$$-$RANDOM"
export ORA_PASSWORD

"$run" --check "$here/samples/feed.csv" > /dev/null 2>&1
expect_code "check mode accepts the clean sample feed" 0 $?
[[ ! -e $tmp/args.log ]] && ok "check mode never calls SQL*Plus" || bad "check mode called SQL*Plus"

printf 'act,id\nprovision,1,ABC,DATA_ANALYST\n' > "$tmp/badheader.csv"
"$run" "$tmp/badheader.csv" > /dev/null 2>&1
expect_code "wrong header stops the run" 2 $?

"$run" "$tmp/missing.csv" > /dev/null 2>&1
expect_code "missing feed stops the run" 2 $?

(unset ORA_PASSWORD; "$run" "$here/samples/feed.csv" > /dev/null 2>&1)
[[ $? -ne 0 ]] && ok "missing ORA_PASSWORD stops the run" || bad "ran without ORA_PASSWORD"

rm -f "$tmp"/*.log
"$run" "$here/samples/feed.csv" > "$tmp/out" 2>&1
expect_code "clean feed applies every line" 0 $?
[[ $(wc -l < "$tmp/args.log") -eq 4 ]] && ok "one SQL*Plus call per line" || bad "wrong number of calls"
if grep -qF "$ORA_PASSWORD" "$tmp/args.log"; then bad "password appeared on the command line"; else ok "password never on the command line"; fi
grep -qF "$ORA_PASSWORD" "$tmp/stdin.log" && ok "password sent on stdin" || bad "password not sent on stdin"
grep -q "terminate_user('100202'" "$tmp/stdin.log" && ok "terminate line calls terminate_user" || bad "terminate call missing"

rm -f "$tmp"/*.log
"$run" "$here/samples/feed_with_errors.csv" > "$tmp/out" 2>&1
expect_code "feed with errors exits 1" 1 $?
[[ $(wc -l < "$tmp/args.log") -eq 2 ]] && ok "only the 2 valid lines reach the database" || bad "invalid lines reached the database"
if grep -q "X'" "$tmp/stdin.log"; then bad "injection attempt reached SQL*Plus"; else ok "quote injection rejected before SQL*Plus"; fi
grep -q "unknown action 'promote'" "$tmp/out" && ok "unknown action reported" || bad "unknown action not reported"
grep -q "ORA-20002" "$tmp/out" && ok "database error shown for failed line" || bad "database error not shown"
grep -q "1 ok, 4 failed or rejected" "$tmp/out" && ok "summary counts are right" || bad "summary wrong: $(tail -1 "$tmp/out")"

printf 'action,hr_id,username,job_code\r\nterminate,100202,ALEE,\r\n' > "$tmp/crlf.csv"
"$run" --check "$tmp/crlf.csv" > /dev/null 2>&1
expect_code "Windows line endings accepted" 0 $?

printf 'action,hr_id,username,job_code\nterminate,100202,ALEE,,extra\n' > "$tmp/extra.csv"
"$run" --check "$tmp/extra.csv" > /dev/null 2>&1
expect_code "extra fields rejected" 1 $?

echo "$pass passed, $fail failed"
(( fail == 0 ))
