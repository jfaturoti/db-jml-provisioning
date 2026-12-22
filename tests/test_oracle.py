"""Integration tests against a real Oracle database (Oracle Free 23ai in CI).

Skipped unless ORACLE_DSN is set. Also needs ORACLE_SYSTEM_PASSWORD, SVC_PASSWORD and
GATEWAY_PASSWORD. The feed test also needs SQLPLUS and ORA_CONNECT.
"""
import os
import subprocess
import tempfile
import unittest
import uuid

try:
    import oracledb
except ImportError:  # the shell job runs without it
    oracledb = None

DSN = os.environ.get("ORACLE_DSN")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = {"CLAIMS_READ", "CLAIMS_WRITE", "MEMBER_READ", "BILLING_READ", "REPORTING_READ"}

needs_db = unittest.skipUnless(DSN and oracledb, "set ORACLE_DSN to run against Oracle")


def system():
    return oracledb.connect(user="system", password=os.environ["ORACLE_SYSTEM_PASSWORD"], dsn=DSN)


def call(proc, *args):
    with oracledb.connect(user="sailpoint_svc", password=os.environ["SVC_PASSWORD"], dsn=DSN) as c:
        c.cursor().callproc("iam_admin.iam_provision." + proc, list(args))


def rows(sql, **binds):
    with system() as c:
        cur = c.cursor()
        cur.execute(sql, binds)
        return cur.fetchall()


def run_sys(sql):
    """Run one statement as SYSTEM and commit. Oracle rolls back uncommitted changes when a
    connection closes, so without the commit a test's UPDATE would silently disappear."""
    with system() as c:
        c.cursor().execute(sql)
        c.commit()


def roles(user):
    return {r[0] for r in rows("select granted_role from dba_role_privs where grantee = :u", u=user)}


def account_status(user):
    found = rows("select account_status from dba_users where username = :u", u=user)
    return found[0][0] if found else None


def has_create_session(user):
    return bool(rows("select 1 from dba_sys_privs where grantee = :u and privilege = 'CREATE SESSION'", u=user))


def events(run_id):
    return [r[0] for r in rows("select event_type from iam_admin.iam_audit where run_id = :r order by audit_id", r=run_id)]


def agent(name, end_user=None):
    from agent_identity.session import open_agent_session
    return open_agent_session(DSN, os.environ["GATEWAY_PASSWORD"], name, end_user)


@needs_db
class Joiner(unittest.TestCase):
    def test_creates_expired_account_with_catalog_roles(self):
        call("provision_user", "200001", "T_JOIN", "CLAIMS_ANALYST", "t-join")
        self.assertEqual(roles("T_JOIN"), {"CLAIMS_READ", "REPORTING_READ"})
        self.assertEqual(account_status("T_JOIN"), "EXPIRED")
        self.assertTrue(has_create_session("T_JOIN"))
        profile = rows("select profile from dba_users where username = 'T_JOIN'")[0][0]
        self.assertEqual(profile, "IAM_USER_PROFILE")
        self.assertEqual(events("t-join")[0], "PROVISION")
        self.assertEqual(events("t-join")[-1], "DONE")

    def test_repeat_request_is_a_noop(self):
        call("provision_user", "200002", "T_TWICE", "DATA_ANALYST", "t-twice-1")
        call("provision_user", "200002", "T_TWICE", "DATA_ANALYST", "t-twice-2")
        self.assertEqual(events("t-twice-2"), ["NOOP"])

    def test_unknown_job_creates_nothing_and_is_audited(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20002"):
            call("provision_user", "200003", "T_NOJOB", "NO_SUCH_JOB", "t-nojob")
        self.assertIsNone(account_status("T_NOJOB"))
        self.assertEqual(events("t-nojob"), ["FAILED"])

    def test_agent_job_code_refused_for_a_person(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20006"):
            call("provision_user", "200004", "T_WRONGTYPE", "AGENT_REPORTING_READ", "t-type")

    def test_injection_in_username_rejected(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20001"):
            call("provision_user", "200005", "X; DROP USER SYSTEM", "DATA_ANALYST", "t-inject")

    def test_existing_unmanaged_account_left_alone(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20003"):
            call("provision_user", "200006", "SYSTEM", "DATA_ANALYST", "t-system")


@needs_db
class Mover(unittest.TestCase):
    def test_new_roles_added_old_removed_unmanaged_kept(self):
        call("provision_user", "200010", "T_MOVE", "CLAIMS_ANALYST", "t-move-1")
        run_sys("create role t_adhoc_role")
        run_sys("grant t_adhoc_role to t_move")
        call("change_role", "200010", "CLAIMS_PROCESSOR", "t-move-2")
        try:
            self.assertEqual(roles("T_MOVE"), {"CLAIMS_READ", "CLAIMS_WRITE", "T_ADHOC_ROLE"})
            self.assertIn("MOVE", events("t-move-2"))
        finally:
            run_sys("drop role t_adhoc_role")

    def test_unknown_person_refused(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20004"):
            call("change_role", "299999", "DATA_ANALYST", "t-move-unknown")


@needs_db
class Leaver(unittest.TestCase):
    def test_locks_expires_and_revokes(self):
        call("provision_user", "200020", "T_LEAVE", "BILLING_SPECIALIST", "t-leave-1")
        call("terminate_user", "200020", "t-leave-2")
        self.assertIn("LOCKED", account_status("T_LEAVE"))
        self.assertEqual(roles("T_LEAVE") & CATALOG, set())
        self.assertFalse(has_create_session("T_LEAVE"))
        self.assertEqual(rows("select status from iam_admin.iam_managed_user where hr_id = '200020'")[0][0],
                         "TERMINATED")

    def test_open_session_is_ended_and_new_sign_in_blocked(self):
        call("provision_user", "200021", "T_SESS", "DATA_ANALYST", "t-sess-1")
        pw = "T" + uuid.uuid4().hex[:17]  # throwaway, made at run time
        run_sys('alter user t_sess identified by "%s" account unlock' % pw)
        live = oracledb.connect(user="t_sess", password=pw, dsn=DSN)
        try:
            call("terminate_user", "200021", "t-sess-2")
            self.assertIn("SESSIONS_ENDED", events("t-sess-2"))
            with self.assertRaises(oracledb.Error):
                live.cursor().execute("select 1 from dual")
            with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-28000"):
                oracledb.connect(user="t_sess", password=pw, dsn=DSN)
        finally:
            try:
                live.close()
            except oracledb.Error:
                pass

    def test_owned_objects_are_reported(self):
        call("provision_user", "200024", "T_OWNS", "DATA_ANALYST", "t-owns-1")
        run_sys("create sequence t_owns.leftover_seq")
        call("terminate_user", "200024", "t-owns-2")
        self.assertIn("OWNED_OBJECTS", events("t-owns-2"))

    def test_session_control_only_touches_terminated_managed_accounts(self):
        with system() as c:
            ended = c.cursor().var(int)
            with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20020"):
                c.cursor().callproc("iam_ops.end_managed_sessions", ["SYSTEM", ended])


@needs_db
class AuditAndLeastPrivilege(unittest.TestCase):
    def test_audit_table_is_append_only(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20010"):
            run_sys("update iam_admin.iam_audit set detail = 'edited'")
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20010"):
            run_sys("delete from iam_admin.iam_audit")

    def test_service_account_can_only_run_the_package(self):
        with oracledb.connect(user="sailpoint_svc", password=os.environ["SVC_PASSWORD"], dsn=DSN) as c:
            with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-00942|ORA-41900"):
                c.cursor().execute("select count(*) from iam_admin.iam_audit")
            with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-01031|ORA-41900"):
                c.cursor().execute('create user t_bypass identified by "T%s"' % uuid.uuid4().hex[:17])

    def test_audit_records_the_calling_account(self):
        call("provision_user", "200030", "T_WHO", "DATA_ANALYST", "t-who")
        users = {r[0] for r in rows("select db_user from iam_admin.iam_audit where run_id = 't-who'")}
        self.assertEqual(users, {"SAILPOINT_SVC"})


@needs_db
class AgentIdentity(unittest.TestCase):
    def test_agent_runs_as_its_own_identity_through_the_gateway(self):
        call("provision_user", "200050", "T_OWNER", "DATA_ANALYST", "t-agent-1")
        call("provision_agent", "REPORTER", "200050", "AGENT_REPORTING_READ", 30, "t-agent-2")
        auth = rows("select authentication_type from dba_users where username = 'AGT_REPORTER'")[0][0]
        self.assertEqual(auth, "NONE")
        from agent_identity.session import whoami
        with agent("AGT_REPORTER", end_user="jsmith@example.org") as c:
            me = whoami(c)
        self.assertEqual(me["session_user"], "AGT_REPORTER")
        self.assertEqual(me["proxy_user"], "MCP_GATEWAY")
        self.assertEqual(me["client_identifier"], "jsmith@example.org")
        self.assertIn("REPORTING_READ", me["roles"])
        self.assertNotIn("CLAIMS_READ", me["roles"])

    def test_gateway_cannot_act_as_a_person(self):
        call("provision_user", "200051", "T_PERSON", "DATA_ANALYST", "t-agent-person")
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-28150|ORA-01017"):
            oracledb.connect(user="MCP_GATEWAY[T_PERSON]", password=os.environ["GATEWAY_PASSWORD"], dsn=DSN)

    def test_owner_must_be_an_active_person(self):
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20004"):
            call("provision_agent", "NOOWNER", "299998", "AGENT_REPORTING_READ", 30, "t-agent-noowner")

    def test_agents_only_get_agent_job_codes(self):
        call("provision_user", "200052", "T_OWNER2", "DATA_ANALYST", "t-agent-3")
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20006"):
            call("provision_agent", "GREEDY", "200052", "CLAIMS_PROCESSOR", 30, "t-agent-greedy")

    def test_lifetime_is_capped_at_90_days(self):
        call("provision_user", "200053", "T_OWNER3", "DATA_ANALYST", "t-agent-4")
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20001"):
            call("provision_agent", "FOREVER", "200053", "AGENT_REPORTING_READ", 365, "t-agent-forever")

    def test_owner_leaving_locks_their_agents(self):
        call("provision_user", "200054", "T_OWNER4", "DATA_ANALYST", "t-orphan-1")
        call("provision_agent", "HELPER", "200054", "AGENT_REPORTING_READ", 30, "t-orphan-2")
        call("terminate_user", "200054", "t-orphan-3")
        self.assertIn("LOCKED", account_status("AGT_HELPER"))
        self.assertIn("AGENT_LOCK", events("t-orphan-3"))
        # Oracle may answer a refused proxy login with the deliberately vague ORA-01017.
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-28000|ORA-28150|ORA-01017"):
            agent("AGT_HELPER")

    def test_expired_agents_are_locked_by_the_sweep(self):
        call("provision_user", "200055", "T_OWNER5", "DATA_ANALYST", "t-expire-1")
        call("provision_agent", "SHORTLIVED", "200055", "AGENT_REPORTING_READ", 1, "t-expire-2")
        run_sys("update iam_admin.iam_managed_user set expires_at = systimestamp - interval '1' minute "
                "where username = 'AGT_SHORTLIVED'")
        call("expire_agents", "t-expire-3")
        self.assertIn("LOCKED", account_status("AGT_SHORTLIVED"))
        self.assertIn("EXPIRE_RUN", events("t-expire-3"))

    def test_expired_agent_can_be_renewed(self):
        call("provision_user", "200057", "T_OWNER7", "DATA_ANALYST", "t-renew-1")
        call("provision_agent", "RENEWME", "200057", "AGENT_REPORTING_READ", 1, "t-renew-2")
        run_sys("update iam_admin.iam_managed_user set expires_at = systimestamp - interval '1' minute "
                "where username = 'AGT_RENEWME'")
        call("expire_agents", "t-renew-3")
        self.assertIn("LOCKED", account_status("AGT_RENEWME"))
        call("renew_agent", "RENEWME", 30, "t-renew-4")
        self.assertEqual(account_status("AGT_RENEWME"), "OPEN")
        from agent_identity.session import whoami
        with agent("AGT_RENEWME") as c:
            self.assertIn("REPORTING_READ", whoami(c)["roles"])

    def test_retired_agent_cannot_be_renewed(self):
        call("provision_user", "200058", "T_OWNER8", "DATA_ANALYST", "t-renew-5")
        call("provision_agent", "GONE", "200058", "AGENT_REPORTING_READ", 7, "t-renew-6")
        call("retire_agent", "GONE", "t-renew-7")
        with self.assertRaisesRegex(oracledb.DatabaseError, "ORA-20005"):
            call("renew_agent", "GONE", 30, "t-renew-8")

    def test_retire_agent(self):
        call("provision_user", "200056", "T_OWNER6", "DATA_ANALYST", "t-retire-1")
        call("provision_agent", "TEMP", "200056", "AGENT_REPORTING_READ", 7, "t-retire-2")
        call("retire_agent", "TEMP", "t-retire-3")
        self.assertIn("LOCKED", account_status("AGT_TEMP"))
        self.assertEqual(roles("AGT_TEMP") & CATALOG, set())


@needs_db
@unittest.skipUnless(os.environ.get("SQLPLUS"), "set SQLPLUS to run the feed end to end")
class FeedEndToEnd(unittest.TestCase):
    def test_feed_applies_valid_lines_and_reports_bad_ones(self):
        feed = ("action,hr_id,username,job_code\n"
                "provision,200100,T_FEED1,CLAIMS_ANALYST\n"
                "provision,200101,T_FEED2,DATA_ANALYST\n"
                "change,200100,T_FEED1,CLAIMS_PROCESSOR\n"
                "terminate,200101,T_FEED2,\n"
                "provision,200102,T_FEED3,NO_SUCH_JOB\n")
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(feed)
        env = dict(os.environ, ORA_PASSWORD=os.environ["SVC_PASSWORD"])
        try:
            result = subprocess.run([os.path.join(ROOT, "bin", "run_feed.sh"), fh.name],
                                    env=env, capture_output=True, text=True)
        finally:
            os.unlink(fh.name)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("4 ok, 1 failed", result.stdout)
        self.assertEqual(roles("T_FEED1"), {"CLAIMS_READ", "CLAIMS_WRITE"})
        self.assertIn("LOCKED", account_status("T_FEED2"))
        self.assertIsNone(account_status("T_FEED3"))


if __name__ == "__main__":
    unittest.main()
