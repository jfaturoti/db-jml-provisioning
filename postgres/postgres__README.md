# PostgreSQL version

The same joiner, mover and leaver lifecycle as the Oracle version in the repository root,
including AI agent identities, rebuilt for PostgreSQL 16 or later. It reads the same feed
format (`../samples`) and keeps the same rules: only managed accounts and catalog roles are
touched, every input is validated, every request is audited, and the service account can
only call the interface.

## What is different from Oracle, and why

| Topic | Oracle version | PostgreSQL version |
|---|---|---|
| A failed request | DDL commits as it goes, so a half-built account is locked for review | DDL is transactional: the whole request rolls back, nothing is left half-built |
| Recording failures | Autonomous transaction writes the audit row | No autonomous transactions: the function catches the error, writes `FAILED` after the rollback, and returns `ERROR <sqlstate>: <message>` instead of raising |
| Initial credential | Random 18-character password, already expired, never stored | No password at all. `CREATE ROLE ... PASSWORD` text can land in server logs, so the first credential comes through the reset process or directory sign-in |
| Leaver sessions | Ended right after the lock, through `IAM_OPS`, the only account holding `ALTER SYSTEM`. `ALTER USER` commits on its own, so nothing can reconnect in between | Ended with `pg_terminate_backend` (through the narrow `pg_signal_backend` role) in a **second transaction**, after `NOLOGIN` has committed. Ending them earlier would let a connection pool reconnect before the commit |
| Audit protection | Trigger blocks `UPDATE` and `DELETE` | Triggers block `UPDATE`, `DELETE` and `TRUNCATE` |
| Admin scope | `ALTER USER` is system-wide; the package confines it | On 16+, `CREATEROLE` only reaches roles `iam_admin` created, so the database itself enforces the boundary |
| Agent sessions | Proxy login `MCP_GATEWAY[AGT_NAME]` | Gateway signs in and runs `SET ROLE agt_name`; it holds each agent `WITH INHERIT FALSE, SET TRUE`, so it has none of the agent's privileges itself |
| Account policy | Profile: lockout, expiry, reuse, inactivity | No built-in profiles. Use the `credcheck` extension or sign-in through an identity provider |
| Expiry job | `DBMS_SCHEDULER` | `pg_cron` (available on Amazon RDS) or cron calling `psql` |

Every function that runs with the owner's rights pins `search_path`, a test checks that none
were missed, and every dynamic statement quotes names with `format('%I')`.

## Hand-granted access

When a mover or leaver holds a catalog role that someone granted by hand, the package does
not revoke it (it can only revoke grants it made). It records a `MANUAL_GRANT` audit event
naming the role and who granted it, so the access review can follow up. A leaver is still
locked out: `NOLOGIN` blocks sign-in and open sessions are ended.

## Ending sessions after the commit

`terminate_user` runs in one transaction, and `NOLOGIN` only takes effect when that transaction
commits. If it ended the leaver's sessions itself, a connection pool could reconnect in the gap
and get a working session. So it doesn't: `iam.end_terminated_sessions()` ends them, in its own
transaction, once the termination has committed. `bin/run_feed.sh` sends the two as separate
statements on every leaver line. After `retire_agent` or `expire_agents`, call it the same way.
It only touches accounts already marked `TERMINATED`, so it is safe to run at any time.

A leaver who owns objects gets an `OWNED_OBJECTS` audit event. See "Purging a leaver's account"
in the main README before dropping any role.

## AI agent identity

```python
from pg_agent_identity.session import open_agent_session, whoami

conn = open_agent_session("host=db dbname=app", "agt_reporter",
                          end_user="jsmith@example.org", user="mcp_gateway", password=...)
whoami(conn)
# {'session_user': 'mcp_gateway', 'current_user': 'agt_reporter',
#  'application_name': 'agent:agt_reporter', 'end_user': 'jsmith@example.org',
#  'roles': ['reporting_read']}
```

The helper sets `application_name` to `agent:<name>`, which is how the package finds and ends
an agent's sessions when it is retired, expires or loses its owner.

One limit PostgreSQL does not let us close: `SET ROLE` can be undone with `RESET ROLE`. Code
that can send raw SQL on the gateway's connection could switch back to the gateway (which holds
no privileges) or to another agent that gateway serves. Keep the connection inside the MCP
server, never pass raw `SET` or `RESET` statements through from a tool, and use one gateway
per MCP server.

## Running it

```
# as a superuser (or rds_superuser) in the target database
psql -v svc_pw=... -v gw_pw=... -f sql/01_setup.sql
psql -f sql/02_objects.sql
psql -f sql/03_iam.sql

# apply a feed as sailpoint_svc (password from PGPASSFILE or PGPASSWORD, never the command line)
PGHOST=db PGDATABASE=app bin/run_feed.sh ../samples/feed.csv
```

Each function returns `OK`, `NOOP` or `ERROR <sqlstate>: <message>`. Codes `IA001` to `IA006`
match the Oracle error numbers -20001 to -20006 (invalid input, unknown job code, already
exists, not found, not active, wrong identity type).

On Amazon RDS, the installing user needs `SET` on `iam_admin` before running 02 and 03:
`grant iam_admin to <installer> with set true;`.

`sql/99_uninstall.sql` removes everything, including managed roles. It is meant for labs and CI.

## Tests

- `tests/test_run_feed.sh`: 17 checks of the feed runner with a stand-in for psql.
- `tests/test_postgres.py`: 29 integration tests, including a request that fails halfway and
  leaves nothing behind, leaver and agent sessions being ended, manual grants being reported,
  `TRUNCATE` on the audit table being blocked, every function pinning `search_path`, and a feed
  applied end to end by the scheduled runner.
- CI runs them on PostgreSQL 16, 17 and 18, then uninstalls and checks no roles are left.
