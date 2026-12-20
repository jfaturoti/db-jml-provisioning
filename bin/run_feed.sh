#!/usr/bin/env bash
# Apply a SailPoint-style joiner/mover/leaver feed through the IAM_PROVISION package.
#
#   run_feed.sh [--check] FEED.csv
#
# Feed header: action,hr_id,username,job_code
#   provision  hr_id, username and job_code required
#   change     hr_id and job_code required
#   terminate  hr_id required
#
# Environment:
#   ORA_CONNECT   connect string, for example //db-host:1521/FREEPDB1 (not needed with --check)
#   ORA_USER      defaults to sailpoint_svc, which can only execute the package
#   ORA_PASSWORD  sent to SQL*Plus on stdin, never on the command line
#   SQLPLUS       SQL*Plus command, default "sqlplus" (for example "docker exec -i db sqlplus")
#
# Each line is validated before anything runs. Invalid lines are rejected and the rest
# still run. Exit codes: 0 every line applied, 1 one or more lines failed or were
# rejected, 2 unusable feed or settings (nothing was run).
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
  : "${ORA_CONNECT:?set ORA_CONNECT, for example //db-host:1521/FREEPDB1}"
  : "${ORA_PASSWORD:?set ORA_PASSWORD}"
  [[ $ORA_PASSWORD != *'"'* ]] || { echo "ORA_PASSWORD cannot contain a double quote" >&2; exit 2; }
  ORA_USER=${ORA_USER:-sailpoint_svc}
  read -r -a sqlplus_cmd <<< "${SQLPLUS:-sqlplus}"
fi

run_id="feed-$(date -u +%Y%m%dT%H%M%SZ)-$$"
applied=0
failed=0
lineno=1

reject() { echo "line $lineno: rejected ($1)" >&2; failed=$((failed + 1)); }

apply() {
  local call=$1 out rc=0
  out=$("${sqlplus_cmd[@]}" -s -L /nolog 2>&1 <<SQL
whenever sqlerror exit failure
whenever oserror exit failure
set feedback off heading off
connect ${ORA_USER}/"${ORA_PASSWORD}"@${ORA_CONNECT}
begin
  ${call}
end;
/
exit success
SQL
) || rc=$?
  if (( rc == 0 )); then
    applied=$((applied + 1))
    echo "line $lineno: ok"
  else
    failed=$((failed + 1))
    echo "line $lineno: failed: $(grep -m 2 -E 'ORA-|SP2-' <<< "$out" | tr '\n' ' ')" >&2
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
      call="iam_admin.iam_provision.provision_user('$hr_id', '$username', '$job_code', '$run_id');" ;;
    change)
      [[ -n $job_code ]] || { reject "change needs job_code"; continue; }
      call="iam_admin.iam_provision.change_role('$hr_id', '$job_code', '$run_id');" ;;
    terminate)
      call="iam_admin.iam_provision.terminate_user('$hr_id', '$run_id');" ;;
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
