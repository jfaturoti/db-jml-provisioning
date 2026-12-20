# db-jml-provisioning

Joiner, mover and leaver automation for database accounts, driven by an identity governance
feed (SailPoint-style CSV), with every step audited. It also gives AI agents, such as an MCP
server's database tools, their own identity: no password, a named owner, read-only access and
a hard expiry.

It comes in two versions that read the same feed:

- **Oracle** (this page): written for 19c, tested on 18c XE.
- **PostgreSQL** ([`postgres/`](postgres/)): PostgreSQL 16 or later, tested on 16, 17 and 18.
  Its README explains where the two designs differ and why (transactional DDL, no autonomous
  transactions, no proxy login).

The rest of this page covers the Oracle version.

> **About this repository.** This is a public re-creation of a pattern I built in a
> previous role, written from scratch with made-up roles, job codes and people. It contains
> no employer code or data. The AI agent identity part is a lab I designed for this
> repository; it was not part of that work.

## The problem it solves

Before automation, the DBA team created, changed and dropped database accounts by hand from
tickets. Access lagged behind HR changes, and terminated people could keep database access
for days. This moves the work into one PL/SQL package that the identity governance tool
calls, and makes every change traceable.

## How it works

```
SailPoint feed (CSV)                      MCP server
      |                                       |  one credential (vault)
bin/run_feed.sh                         MCP_GATEWAY
  validates every line                        |  proxy session
  password on stdin only                      v
      |                                  AGT_<name>  (no password, read-only roles)
      v                                       ^
SAILPOINT_SVC  -- EXECUTE only -->  IAM_ADMIN.IAM_PROVISION
                                        |  role catalog, managed accounts,
                                        |  append-only audit
                                        v
                                   database accounts
```

| Event | What the package does |
|---|---|
| Joiner (`provision_user`) | Creates the account with a random 18-character password (letters and digits, about 100 random bits) that is already expired and never stored, assigns `IAM_USER_PROFILE`, grants `CREATE SESSION` plus the roles the job code maps to |
| Mover (`change_role`) | Grants the new job's roles **first**, then revokes catalog roles the new job does not include, so there is no access gap. Roles granted outside the catalog are left alone |
| Leaver (`terminate_user`) | **Locks and expires the account first**, then revokes catalog roles and `CREATE SESSION`, reports sessions still open, and locks any AI agents the person owned |
| Agent joiner (`provision_agent`) | Creates `AGT_<name>` with `NO AUTHENTICATION`, agent-only roles, a named active owner, a 1 to 90 day lifetime, and allows a proxy connection only from `MCP_GATEWAY` |
| Agent renewal (`renew_agent`) | Extends an agent's lifetime by up to 90 days, only while its owner is still active. An agent locked by expiry comes back with its roles; one retired on request or locked because its owner left needs a new request |
| Agent leaver (`retire_agent`, `expire_agents`) | Locks the agent, removes its proxy grant and roles. A daily scheduler job locks agents past their expiry |

## Guardrails

**Scope**
- The package only changes accounts listed in `IAM_MANAGED_USER`. Asking it to provision an
  account that already exists (for example `SYSTEM`) fails.
- It only grants or revokes roles listed in `IAM_ROLE_CATALOG`. Job codes are typed `HUMAN`
  or `AGENT`, and one type can never receive the other's job codes.

**Least privilege**
- `SAILPOINT_SVC` can run the package and nothing else: it cannot read the tables or create
  accounts directly.
- `IAM_ADMIN` creates the catalog roles, so it holds them with admin option and needs no
  `GRANT ANY ROLE`. It does not get `ALTER SYSTEM`, which is why open sessions are reported
  instead of killed.
- `MCP_GATEWAY` has no roles. It can only open proxy sessions as agents that were granted to it.

**Fail closed**
- Every input is checked against a pattern, and identifiers are quoted with `DBMS_ASSERT`
  before any dynamic DDL.
- If provisioning fails after the account exists, the account is locked and marked `FAILED`
  for review.
- `run_feed.sh` rejects invalid lines before any SQL runs, keeps going with valid lines, and
  exits 1 if anything failed (2 if the feed itself is unusable).

**Audit**
- Each request, step and outcome is written to `IAM_AUDIT`, including failures, with the
  calling account recorded. DDL commits on its own, so steps are logged as they happen,
  through an autonomous transaction.
- A trigger blocks `UPDATE` and `DELETE` on `IAM_AUDIT`.

**Credentials**
- Initial passwords are never printed, logged or returned. The feed password goes to SQL*Plus
  on stdin, not on the command line. Agents have no password at all.

## NIST 800-53 mapping

| Control | Where |
|---|---|
| AC-2 Account management | Joiner, mover and leaver procedures; managed account register |
| AC-2(3) Disable accounts | `inactive_account_time 90` in the profile; agent expiry sweep |
| AC-6 Least privilege | Role catalog, execute-only service account, read-only agent roles |
| IA-5 Authenticator management | Random expired initial passwords; password rules in the profile; no agent passwords |
| PS-4 Personnel termination | `terminate_user` locks first and revokes access |
| PS-5 Personnel transfer | `change_role` |
| AU-9 Protection of audit information | Append-only trigger on `IAM_AUDIT` |

## AI agent identity (MCP)

This repository covers the database side of the pattern: the agent's identity, its access and
its lifecycle, plus the session helper an MCP server would call. It does not include an MCP
server itself.

An MCP server that queries the database should not share a person's account or hold a
password per agent. Here, the server keeps one credential (for `MCP_GATEWAY`) and opens a
proxy session as each agent:

```python
from agent_identity.session import open_agent_session, whoami

conn = open_agent_session("db-host:1521/ORCLPDB1", gateway_password, "AGT_REPORTER",
                          end_user="jsmith@example.org")
whoami(conn)
# {'session_user': 'AGT_REPORTER', 'proxy_user': 'MCP_GATEWAY',
#  'client_identifier': 'jsmith@example.org', 'roles': ['REPORTING_READ']}
```

The database then attributes every query to the agent, the gateway and the person the agent
is acting for. What the agent can read is decided by its roles, not by the MCP server.

Two things to know:
- **The end user is reported by the MCP server, not verified by the database.** It is good
  for attribution and audit, not for access decisions. Access comes only from the agent's roles.
- **The gateway credential reaches every agent granted to it.** Use one gateway per MCP server
  so a leaked credential exposes only that server's agents, keep it in a vault, and rotate it.

## Running it

Written for Oracle 19c (it needs 18c or later, because agent accounts use `NO AUTHENTICATION`).
Oracle publishes no free 19c container image, so CI runs the full test suite on 18c XE, the
nearest free release: 19c is the long-term release of the same 12.2 code line. The scripts
assume a `USERS` tablespace and work in a PDB or a 19c non-CDB.

Install:

```
-- as SYS
@sql/01_setup.sql <iam_admin_password> <sailpoint_svc_password> <mcp_gateway_password>
-- as IAM_ADMIN
@sql/02_objects.sql
@sql/03_iam_provision.sql
```

Apply a feed:

```
export ORA_CONNECT=//db-host:1521/ORCLPDB1 ORA_PASSWORD=...   # sailpoint_svc
bin/run_feed.sh --check samples/feed.csv    # validate only, nothing runs
bin/run_feed.sh samples/feed.csv
```

`sql/99_uninstall.sql` (as SYS) removes everything, including managed accounts. It is meant
for labs and CI.

## Tests

- `tests/test_run_feed.sh`: 18 checks of the feed runner with a stand-in for SQL*Plus,
  including quote injection, passwords never appearing on the command line, and exit codes.
- `tests/test_oracle.py`: 24 integration tests against a real database covering joiners,
  movers, leavers, open sessions, the append-only audit table, service account limits, and
  every agent identity rule (proxy-only access, owner checks, the 90-day cap, owner
  termination, the expiry sweep and renewal).
- CI runs the Oracle suite on 18c XE (the free stand-in for 19c) and the PostgreSQL suite on 16,
  17 and 18, each in its own container (install, test, uninstall), plus both feed runner suites
  and a gitleaks secret scan.

## Limitations

- New accounts start with an expired password that nobody knows, by design. People get their
  first credential through the normal password-reset process, or the account can be switched
  to directory sign-in.
- Rehires are not automated. Provisioning an hr_id that already has a terminated account fails
  with a message asking for review, because a rehire may need a different job code or a new
  account name.
- `ALTER USER` is a system privilege. The package confines it to managed accounts, but
  `IAM_ADMIN` itself must be protected: lock it after installing, and change the package
  through reviewed releases.
- `TRUNCATE` bypasses triggers. Send `IAM_AUDIT` to a central log store if it must be tamper-evident.
- Open sessions are reported, not ended. Ending them needs `ALTER SYSTEM`, which belongs to
  a separate DBA process.
- Passwords containing a double quote are not supported by `run_feed.sh`.

## License

MIT
