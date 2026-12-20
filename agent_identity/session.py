"""Open a database session as an AI agent's own identity, the way an MCP server would.

The MCP server holds one credential, for MCP_GATEWAY, ideally fetched from a vault at
start-up. For each tool call it opens a proxy session as the agent's own account
(AGT_<name>), which has no password of its own. The database then sees:

  SESSION_USER       AGT_<name>   whose roles decide what the tool can read
  PROXY_USER         MCP_GATEWAY  which server opened the session
  CLIENT_IDENTIFIER  end user     the person the agent is acting for, if any

so every query is attributed to the agent, the gateway and the person behind it.
"""
import re

import oracledb

AGENT_RE = re.compile(r"AGT_[A-Z][A-Z0-9_]{2,25}")
END_USER_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")


def open_agent_session(dsn, gateway_password, agent, end_user=None, gateway_user="MCP_GATEWAY"):
    """Return a connection running as `agent`, proxied through the gateway account.

    Raises ValueError for a malformed agent or end-user name, and oracledb.DatabaseError
    when the database refuses the session (for example ORA-28000 once the agent is locked,
    or ORA-28150 if the gateway is not allowed to act as that account).
    """
    if not AGENT_RE.fullmatch(agent or ""):
        raise ValueError("agent must look like AGT_NAME")
    if end_user is not None and not END_USER_RE.fullmatch(end_user):
        raise ValueError("end_user may hold letters, digits and _ . @ - only")
    conn = oracledb.connect(user="%s[%s]" % (gateway_user, agent), password=gateway_password, dsn=dsn)
    if end_user:
        conn.client_identifier = end_user
    return conn


def whoami(conn):
    """The identity attributes the database records for this session."""
    with conn.cursor() as cur:
        cur.execute("""select sys_context('USERENV', 'SESSION_USER'),
                              sys_context('USERENV', 'PROXY_USER'),
                              sys_context('USERENV', 'CLIENT_IDENTIFIER')
                         from dual""")
        session_user, proxy_user, client_id = cur.fetchone()
        cur.execute("select role from session_roles order by role")
        roles = [r[0] for r in cur.fetchall()]
    return {"session_user": session_user, "proxy_user": proxy_user,
            "client_identifier": client_id, "roles": roles}
