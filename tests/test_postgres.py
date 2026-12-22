"""Integration tests against a real PostgreSQL 16+ database.

Skipped unless PGHOST is set. Needs PG_SUPER_PASSWORD (for user postgres), SVC_PASSWORD and
GATEWAY_PASSWORD, plus PGPORT and PGDATABASE as needed. The install scripts must have run.
"""
import os
import subprocess
import tempfile
import unittest
import uuid

try:
    import psycopg
except ImportError:
    psycopg = None

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = {"claims_read", "claims_write", "member_read", "billing_read", "reporting_read"}
needs_db = unittest.skipUnless(os.environ.get("PGHOST") and psycopg, "set PGHOST to run against PostgreSQL")


def connect(user, password, **kw):
    return psycopg.connect(user=user, password=password, autocommit=True, **kw)


def su():
    return connect("postgres", os.environ["PG_SUPER_PASSWORD"])


def call(fn, *args):
    """Call an iam function as the service account and return its status text."""
    marks = ", ".join(["%s"] * len(args))
    with connect("sailpoint_svc", os.environ["SVC_PASSWORD"]) as c:
        return c.execute("select iam.%s(%s)" % (fn, marks), args).fetchone()[0]


def q(sql, *args):
    with su() as c:
        return c.execute(sql, args).fetchall()


def run_su(sql):
    with su() as c:
        c.execute(sql)


def memberships(user):
    return {r[0] for r in q("""select g.rolname from pg_auth_members m
                                 join pg_roles g on g.oid = m.roleid
                                 join pg_roles u on u.oid = m.member
                                where u.rolname = %s""", user)}


def role(user):
    rows = q("select rolcanlogin, rolpassword is not null from pg_authid where rolname = %s", user)
    return rows[0] if rows else None


def events(run_id):
    return [r[0] for r in q("select event_type from iam.audit where run_id = %s order by audit_id", run_id)]


def agent(name, end_user=None):
    from pg_agent_identity.session import open_agent_session
    return open_agent_session("", name, end_user, user="mcp_gateway",
                              password=os.environ["GATEWAY_PASSWORD"])


def password():
    return "T" + uuid.uuid4().hex[:17]


@needs_db
class Joiner(unittest.TestCase):
    def test_login_role_without_password_and_catalog_roles(self):
        self.assertEqual(call("provision_user", "300001", "T_JOIN", "CLAIMS_ANALYST", "p-join"), "OK")
        self.assertEqual(role("t_join"), (True, False))  # can log in, but has no password
        self.assertEqual(memberships("t_join"), {"iam_connect", "claims_read", "reporting_read"})
        self.assertEqual(events("p-join")[0], "PROVISION")
        self.assertEqual(events("p-join")[-1], "DONE")

    def test_repeat_request_is_a_noop(self):
        call("provision_user", "300002", "T_TWICE", "DATA_ANALYST", "p-twice-1")
        self.assertEqual(call("provision_user", "300002", "T_TWICE", "DATA_ANALYST", "p-twice-2"), "NOOP")

    def test_unknown_job_creates_nothing_and_is_audited(self):
        result = call("provision_user", "300003", "T_NOJOB", "NO_SUCH_JOB", "p-nojob")
        self.assertTrue(result.startswith("ERROR IA002"), result)
        self.assertIsNone(role("t_nojob"))
        self.assertEqual(events("p-nojob"), ["FAILED"])

    def test_failure_midway_rolls_back_everything(self):
        run_su("insert into iam.job_code values ('GHOST_JOB', 'HUMAN')")
        run_su("insert into iam.role_catalog values ('GHOST_JOB', 'claims_read'), ('GHOST_JOB', 'ghost_role')")
        try:
            result = call("provision_user", "300004", "T_HALF", "GHOST_JOB", "p-half")
            self.assertTrue(result.startswith("ERROR 42704"), result)  # role "ghost_role" does not exist
            self.assertIsNone(role("t_half"))
            self.assertEqual(q("select count(*) from iam.managed_user where hr_id = '300004'")[0][0], 0)
            self.assertEqual(events("p-half"), ["FAILED"])
        finally:
            run_su("delete from iam.role_catalog where job_code = 'GHOST_JOB'")
            run_su("delete from iam.job_code where job_code = 'GHOST_JOB'")

    def test_agent_job_code_refused_for_a_person(self):
        self.assertTrue(call("provision_user", "300005", "T_TYPE", "AGENT_REPORTING_READ", "p-type")
                        .startswith("ERROR IA006"))

    def test_injection_and_reserved_names_rejected(self):
        for name in ("x; drop role postgres", "pg_evil", "agt_sneaky"):
            self.assertTrue(call("provision_user", "300006", name, "DATA_ANALYST", "p-inject")
                            .startswith("ERROR IA001"), name)

    def test_existing_unmanaged_role_left_alone(self):
        self.assertTrue(call("provision_user", "300007", "postgres", "DATA_ANALYST", "p-postgres")
                        .startswith("ERROR IA003"))


@needs_db
class Mover(unittest.TestCase):
    def test_new_roles_added_old_removed_manual_grants_reported(self):
        call("provision_user", "300010", "T_MOVE", "CLAIMS_ANALYST", "p-move-1")
        run_su("create role t_adhoc_role")
        try:
            run_su("grant t_adhoc_role to t_move")
            run_su("grant billing_read to t_move")  # catalog role granted by hand
            self.assertEqual(call("change_role", "300010", "CLAIMS_PROCESSOR", "p-move-2"), "OK")
            self.assertEqual(memberships("t_move"),
                             {"iam_connect", "claims_read", "claims_write", "billing_read", "t_adhoc_role"})
            self.assertIn("MANUAL_GRANT", events("p-move-2"))
        finally:
            run_su("drop role t_adhoc_role")

    def test_unknown_person_refused(self):
        self.assertTrue(call("change_role", "399999", "DATA_ANALYST", "p-move-x").startswith("ERROR IA004"))


@needs_db
class Leaver(unittest.TestCase):
    def test_blocks_sign_in_and_revokes(self):
        call("provision_user", "300020", "T_LEAVE", "BILLING_SPECIALIST", "p-leave-1")
        self.assertEqual(call("terminate_user", "300020", "p-leave-2"), "OK")
        self.assertEqual(role("t_leave")[0], False)
        self.assertEqual(memberships("t_leave"), set())
        self.assertEqual(q("select status from iam.managed_user where hr_id = '300020'")[0][0], "TERMINATED")

    def test_open_session_is_ended(self):
        call("provision_user", "300021", "T_SESS", "DATA_ANALYST", "p-sess-1")
        pw = password()
        run_su("alter role t_sess password '%s'" % pw)
        live = connect("t_sess", pw)
        try:
            self.assertEqual(call("terminate_user", "300021", "p-sess-2"), "OK")
            # Committed: new sign-ins are refused, even before any session is ended.
            with self.assertRaises(psycopg.OperationalError):
                connect("t_sess", pw)
            # The open session survives the termination itself...
            self.assertEqual(live.execute("select 1").fetchone()[0], 1)
            # ...and is ended by the separate call that runs after the commit.
            self.assertTrue(call("end_terminated_sessions", "p-sess-3").startswith("OK 1 "))
            self.assertIn("SESSIONS_ENDED", events("p-sess-3"))
            with self.assertRaises(psycopg.OperationalError):
                live.execute("select 1")
        finally:
            live.close()

    def test_sessions_of_active_people_are_never_ended(self):
        call("provision_user", "300022", "T_STAYS", "DATA_ANALYST", "p-stay-1")
        pw = password()
        run_su("alter role t_stays password '%s'" % pw)
        live = connect("t_stays", pw)
        try:
            call("end_terminated_sessions", "p-stay-2")
            self.assertEqual(live.execute("select 1").fetchone()[0], 1)
        finally:
            live.close()

    def test_owned_objects_are_reported(self):
        call("provision_user", "300023", "T_OWNS", "DATA_ANALYST", "p-owns-1")
        run_su("create table public.t_owned_by_leaver (x int)")
        try:
            run_su("alter table public.t_owned_by_leaver owner to t_owns")
            self.assertEqual(call("terminate_user", "300023", "p-owns-2"), "OK")
            self.assertIn("OWNED_OBJECTS", events("p-owns-2"))
        finally:
            run_su("drop table public.t_owned_by_leaver")


@needs_db
class AuditAndLeastPrivilege(unittest.TestCase):
    def test_audit_table_is_append_only(self):
        for sql in ("update iam.audit set detail = 'edited'", "delete from iam.audit",
                    "truncate iam.audit"):
            with self.assertRaisesRegex(psycopg.Error, "append-only"):
                run_su(sql)

    def test_service_account_can_only_call_the_interface(self):
        with connect("sailpoint_svc", os.environ["SVC_PASSWORD"]) as c:
            for sql in ("select count(*) from iam.audit",
                        "select iam.log('x', 'FORGED', null, null, null)",
                        "create role t_bypass",
                        "select iam.run_ddl('x', null, null, 'create role t_bypass2', 'x')"):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg=sql):
                    c.execute(sql)

    def test_audit_records_the_calling_account(self):
        call("provision_user", "300030", "T_WHO", "DATA_ANALYST", "p-who")
        self.assertEqual({r[0] for r in q("select db_user from iam.audit where run_id = 'p-who'")},
                         {"sailpoint_svc"})

    def test_functions_pin_search_path(self):
        unpinned = q("""select p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace
                         where n.nspname = 'iam'
                           and not exists (select 1 from unnest(coalesce(p.proconfig, '{}')) c
                                            where starts_with(c, 'search_path='))""")
        self.assertEqual(unpinned, [])


@needs_db
class AgentIdentity(unittest.TestCase):
    def test_agent_runs_as_its_own_role_through_the_gateway(self):
        call("provision_user", "300050", "T_OWNER", "DATA_ANALYST", "p-agent-1")
        self.assertEqual(call("provision_agent", "reporter", "300050", "AGENT_REPORTING_READ", 30, "p-agent-2"), "OK")
        self.assertEqual(role("agt_reporter"), (False, False))  # cannot sign in, no password
        from pg_agent_identity.session import whoami
        with agent("agt_reporter", end_user="jsmith@example.org") as c:
            me = whoami(c)
        self.assertEqual(me["session_user"], "mcp_gateway")
        self.assertEqual(me["current_user"], "agt_reporter")
        self.assertEqual(me["end_user"], "jsmith@example.org")
        self.assertEqual(me["roles"], ["reporting_read"])

    def test_gateway_does_not_inherit_agent_privileges(self):
        call("provision_user", "300051", "T_OWNER1", "DATA_ANALYST", "p-agent-3")
        call("provision_agent", "inherit_chk", "300051", "AGENT_REPORTING_READ", 30, "p-agent-4")
        with connect("mcp_gateway", os.environ["GATEWAY_PASSWORD"]) as c:
            held = c.execute("select pg_has_role('mcp_gateway', 'reporting_read', 'USAGE')").fetchone()[0]
        self.assertFalse(held)

    def test_gateway_cannot_become_a_person(self):
        call("provision_user", "300052", "T_PERSON", "DATA_ANALYST", "p-agent-5")
        with connect("mcp_gateway", os.environ["GATEWAY_PASSWORD"]) as c:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                c.execute("set role t_person")

    def test_owner_must_be_an_active_person(self):
        self.assertTrue(call("provision_agent", "noowner", "399998", "AGENT_REPORTING_READ", 30, "p-agent-6")
                        .startswith("ERROR IA004"))

    def test_agents_only_get_agent_job_codes(self):
        call("provision_user", "300053", "T_OWNER2", "DATA_ANALYST", "p-agent-7")
        self.assertTrue(call("provision_agent", "greedy", "300053", "CLAIMS_PROCESSOR", 30, "p-agent-8")
                        .startswith("ERROR IA006"))

    def test_lifetime_is_capped_at_90_days(self):
        call("provision_user", "300054", "T_OWNER3", "DATA_ANALYST", "p-agent-9")
        self.assertTrue(call("provision_agent", "forever", "300054", "AGENT_REPORTING_READ", 365, "p-agent-10")
                        .startswith("ERROR IA001"))

    def test_owner_leaving_locks_agents_and_ends_their_sessions(self):
        call("provision_user", "300055", "T_OWNER4", "DATA_ANALYST", "p-orphan-1")
        call("provision_agent", "helper", "300055", "AGENT_REPORTING_READ", 30, "p-orphan-2")
        live = agent("agt_helper")
        try:
            self.assertEqual(call("terminate_user", "300055", "p-orphan-3"), "OK")
            self.assertIn("AGENT_LOCK", events("p-orphan-3"))
            call("end_terminated_sessions", "p-orphan-4")
            self.assertIn("SESSIONS_ENDED", events("p-orphan-4"))
            with self.assertRaises(psycopg.OperationalError):
                live.execute("select 1")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                agent("agt_helper")
        finally:
            live.close()

    def test_expired_agents_are_locked_by_the_sweep(self):
        call("provision_user", "300056", "T_OWNER5", "DATA_ANALYST", "p-expire-1")
        call("provision_agent", "shortlived", "300056", "AGENT_REPORTING_READ", 1, "p-expire-2")
        run_su("update iam.managed_user set expires_at = now() - interval '1 minute' where username = 'agt_shortlived'")
        self.assertEqual(call("expire_agents", "p-expire-3"), "OK")
        self.assertEqual(memberships("agt_shortlived"), set())
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            agent("agt_shortlived")

    def test_expired_agent_can_be_renewed(self):
        call("provision_user", "300057", "T_OWNER6", "DATA_ANALYST", "p-renew-1")
        call("provision_agent", "renewme", "300057", "AGENT_REPORTING_READ", 1, "p-renew-2")
        run_su("update iam.managed_user set expires_at = now() - interval '1 minute' where username = 'agt_renewme'")
        call("expire_agents", "p-renew-3")
        self.assertEqual(call("renew_agent", "renewme", 30, "p-renew-4"), "OK")
        from pg_agent_identity.session import whoami
        with agent("agt_renewme") as c:
            self.assertEqual(whoami(c)["roles"], ["reporting_read"])

    def test_retired_agent_cannot_be_renewed(self):
        call("provision_user", "300058", "T_OWNER7", "DATA_ANALYST", "p-renew-5")
        call("provision_agent", "gone", "300058", "AGENT_REPORTING_READ", 7, "p-renew-6")
        self.assertEqual(call("retire_agent", "gone", "p-renew-7"), "OK")
        self.assertTrue(call("renew_agent", "gone", 30, "p-renew-8").startswith("ERROR IA005"))


@needs_db
class FeedEndToEnd(unittest.TestCase):
    def test_feed_applies_valid_lines_and_reports_bad_ones(self):
        feed = ("action,hr_id,username,job_code\n"
                "provision,300100,T_FEED1,CLAIMS_ANALYST\n"
                "provision,300101,T_FEED2,DATA_ANALYST\n"
                "change,300100,T_FEED1,CLAIMS_PROCESSOR\n"
                "terminate,300101,T_FEED2,\n"
                "provision,300102,T_FEED3,NO_SUCH_JOB\n")
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(feed)
        env = dict(os.environ, PGUSER="sailpoint_svc", PGPASSWORD=os.environ["SVC_PASSWORD"])
        try:
            result = subprocess.run(["bash", os.path.join(HERE, "bin", "run_feed.sh"), fh.name],
                                    env=env, capture_output=True, text=True)
        finally:
            os.unlink(fh.name)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("4 ok, 1 failed", result.stdout)
        self.assertEqual(memberships("t_feed1"), {"iam_connect", "claims_read", "claims_write"})
        self.assertFalse(role("t_feed2")[0])
        self.assertIsNone(role("t_feed3"))


@needs_db
class ScheduledFeed(unittest.TestCase):
    """bin/scheduled_feed.sh picking a feed up from an inbox, the way cron would."""

    def test_inbox_feed_is_applied_and_archived(self):
        root = os.path.dirname(HERE)
        with tempfile.TemporaryDirectory() as work:
            inbox = os.path.join(work, "jml", "inbox")
            os.makedirs(inbox)
            feed = os.path.join(inbox, "sailpoint-export.csv")
            with open(feed, "w", encoding="utf-8") as fh:
                fh.write("action,hr_id,username,job_code\n"
                         "provision,300200,T_CRON1,DATA_ANALYST\n")
            old = os.path.getmtime(feed) - 600
            os.utime(feed, (old, old))
            env_file = os.path.join(work, "feed.env")
            with open(env_file, "w", encoding="utf-8") as fh:
                fh.write("PGUSER=sailpoint_svc\nPGPASSWORD=%s\n" % os.environ["SVC_PASSWORD"])
            os.chmod(env_file, 0o600)
            env = {k: v for k, v in os.environ.items() if not k.startswith("PGUSER") and k != "PGPASSWORD"}
            result = subprocess.run(["bash", os.path.join(root, "bin", "scheduled_feed.sh"), "--engine", "postgres",
                                     "--dir", os.path.join(work, "jml"), "--env-file", env_file],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            archived = os.listdir(os.path.join(work, "jml", "done"))
            self.assertEqual(len([f for f in archived if f.endswith(".csv")]), 1, archived)
            self.assertEqual(os.listdir(inbox), [])
        self.assertEqual(memberships("t_cron1"), {"iam_connect", "reporting_read"})


if __name__ == "__main__":
    unittest.main()
