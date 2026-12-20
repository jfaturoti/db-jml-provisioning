"""Open a PostgreSQL session as an AI agent's own role, the way an MCP server would.

PostgreSQL has no proxy login, so the MCP server signs in as MCP_GATEWAY (one credential,
ideally from a vault) and switches to the agent's role with SET ROLE. The gateway was
granted each agent role WITH INHERIT FALSE, SET TRUE: it can switch into the agent, but
holds none of the agent's privileges itself. The database then sees:

  session_user      mcp_gateway        which server opened the session
  current_user      agt_<name>         whose roles decide what the tool can read
  application_name  agent:agt_<name>   lets the package end this session when the agent is locked
  app.end_user      end user           the person the agent is acting for, if any

Keep the connection inside the MCP server. Code that can send raw SQL on it could run
RESET ROLE or SET ROLE to another agent this gateway serves, so use one gateway per server.
"""
import re

import psycopg
from psycopg import sql

AGENT_RE = re.compile(r"agt_[a-z][a-z0-9_]{2,25}")
END_USER_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")


def open_agent_session(conninfo, agent, end_user=None, **kwargs):
    """Return a connection running as `agent`, opened by the gateway role.

    `conninfo` and `kwargs` are passed to psycopg.connect and must sign in as mcp_gateway.
    Raises ValueError for a malformed agent or end-user name, and psycopg.Error when the
    database refuses (for example after the agent was locked and its grant removed).
    """
    if not AGENT_RE.fullmatch(agent or ""):
        raise ValueError("agent must look like agt_name")
    if end_user is not None and not END_USER_RE.fullmatch(end_user):
        raise ValueError("end_user may hold letters, digits and _ . @ - only")
    conn = psycopg.connect(conninfo, application_name="agent:" + agent, autocommit=True, **kwargs)
    try:
        conn.execute(sql.SQL("set role {}").format(sql.Identifier(agent)))
        if end_user:
            conn.execute("select set_config('app.end_user', %s, false)", (end_user,))
    except Exception:
        conn.close()
        raise
    return conn


def whoami(conn):
    """The identity attributes the database records for this session."""
    row = conn.execute("""
        select session_user, current_user, current_setting('application_name'),
               current_setting('app.end_user', true),
               array(select r.rolname from pg_roles r
                      where r.rolname <> current_user and r.rolname not like 'pg\\_%'
                        and pg_has_role(current_user, r.oid, 'USAGE')
                      order by r.rolname)
    """).fetchone()
    return {"session_user": row[0], "current_user": row[1], "application_name": row[2],
            "end_user": row[3] or None, "roles": list(row[4])}
