#!/usr/bin/env bash
# Apply a SailPoint-style joiner/mover/leaver feed through the iam functions (PostgreSQL).
#
#   run_feed.sh [--check] FEED.csv
#
# Same feed format as the Oracle runner: action,hr_id,username,job_code
#
# Connection settings are the standard libpq ones (PGHOST, PGPORT, PGDATABASE, PGUSER,
# PGPASSFILE or PGPASSWORD). PGUSER defaults to sailpoint_svc, which can only call the iam
# functions. The password never appears on the command line, and psql never prompts.
# PSQL overrides the psql command (for example "docker exec -i db psql").
#
# Exit codes: 0 every line applied, 1 one or more lines failed or were rejected,
# 2 unusable feed or settings (nothing was run).
set -euo pipefail
umask 077

usage() { echo "usage: $0 [--check] FEED.csv" >&2; exit 2; }

check_only=0
if [[ ${1:-} == --check ]]; then check_only=1; shift; fi
[[ $# -eq 1 ]] || usage
feed=$1
[[ -f $feed && -r $feed ]] || { echo "cannot read $feed" >&2; exit 2; }

readonly header='action,hr_id,username,job_code'
first=$(head -n 1 -- "$feed" | tr -d '\r')
[[ $first == "$header" ]] || { echo "feed header must be: $header" >&2; exit 2; }

if (( ! check_only )); then
  export PGUSER=${PGUSER:-sailpoint_svc}
  read -r -a psql_cmd <<< "${PSQL:-psql}"
fi

run_id="feed-$(date -u +%Y%m%dT%H%M%SZ)-$$"
applied=0
failed=0
lineno=1

reject() { echo "line $lineno: rejected ($1)" >&2; failed=$((failed + 1)); }

# $1 is the SQL call. Values travel as psql variables, which psql quotes with :'name'.
apply() {
  local call=$1 out rc=0
  out=$("${psql_cmd[@]}" -X -w -q -t -A -v ON_ERROR_STOP=1 \
          -v hr_id="$hr_id" -v username="$username" -v job_code="$job_code" -v run_id="$run_id" \
          2>&1 <<< "$call") || rc=$?
  # Every statement must answer OK or NOOP (a leaver line runs two, see below).
  local line good=1
  [[ -n $out ]] || good=0
  while IFS= read -r line; do
    [[ $line == OK* || $line == NOOP* ]] || good=0
  done <<< "$out"
  if (( rc == 0 && good )); then
    applied=$((applied + 1))
    echo "line $lineno: $(head -n 1 <<< "$out" | tr '[:upper:]' '[:lower:]')"
  else
    failed=$((failed + 1))
    echo "line $lineno: failed: $(head -n 2 <<< "$out" | tr '\n' ' ')" >&2
  fi
}

while IFS=, read -r action hr_id username job_code extra || [[ -n ${action:-} ]]; do
  lineno=$((lineno + 1))
  action=${action%$'\r'}; hr_id=${hr_id%$'\r'}; username=${username%$'\r'}
  job_code=${job_code%$'\r'}; extra=${extra%$'\r'}
  [[ -z $action$hr_id$username$job_code$extra ]] && continue
  [[ -z $extra ]] || { reject "too many fields"; continue; }
  [[ $hr_id =~ ^[0-9]{1,10}$ ]] || { reject "hr_id must be 1 to 10 digits"; continue; }
  if [[ -n $username && ! $username =~ ^[A-Za-z][A-Za-z0-9_]{2,29}$ ]]; then
    reject "username must be 3 to 30 letters, digits or underscores, starting with a letter"; continue
  fi
  if [[ -n $job_code && ! $job_code =~ ^[A-Z0-9_]{1,30}$ ]]; then
    reject "job_code must be 1 to 30 capital letters, digits or underscores"; continue
  fi
  case $action in
    provision)
      [[ -n $username && -n $job_code ]] || { reject "provision needs username and job_code"; continue; }
      call="select iam.provision_user(:'hr_id', :'username', :'job_code', :'run_id');" ;;
    change)
      [[ -n $job_code ]] || { reject "change needs job_code"; continue; }
      call="select iam.change_role(:'hr_id', :'job_code', :'run_id');" ;;
    terminate)
      # Two statements, so two transactions: NOLOGIN and the revokes commit first, then the
      # leaver's open sessions are ended. Ending them before the commit would let a connection
      # pool reconnect in between.
      call="select iam.terminate_user(:'hr_id', :'run_id');
select iam.end_terminated_sessions(:'run_id');" ;;
    *) reject "unknown action '$action'"; continue ;;
  esac
  if (( check_only )); then
    applied=$((applied + 1)); echo "line $lineno: valid"
  else
    apply "$call"
  fi
done < <(tail -n +2 -- "$feed")

echo "run $run_id: $applied ok, $failed failed or rejected"
(( failed == 0 ))
