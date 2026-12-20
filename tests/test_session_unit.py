"""Checks on agent_identity.session that need no database."""
import unittest

try:
    from agent_identity.session import open_agent_session
except ImportError:  # oracledb not installed
    open_agent_session = None


@unittest.skipIf(open_agent_session is None, "python-oracledb not installed")
class InputChecks(unittest.TestCase):
    def test_rejects_names_that_are_not_agents(self):
        for name in ("SYSTEM", "T_PERSON", "AGT_x; drop", "", None, "AGT_"):
            with self.assertRaises(ValueError):
                open_agent_session("localhost/none", "pw", name)

    def test_rejects_unsafe_end_user(self):
        with self.assertRaises(ValueError):
            open_agent_session("localhost/none", "pw", "AGT_REPORTER", end_user="a'b")


if __name__ == "__main__":
    unittest.main()
