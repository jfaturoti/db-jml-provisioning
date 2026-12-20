"""Checks on pg_agent_identity.session that need no database."""
import unittest

try:
    from pg_agent_identity.session import open_agent_session
except ImportError:
    open_agent_session = None


@unittest.skipIf(open_agent_session is None, "psycopg not installed")
class InputChecks(unittest.TestCase):
    def test_rejects_names_that_are_not_agents(self):
        for name in ("postgres", "t_person", "agt_x; reset role", "", None, "agt_"):
            with self.assertRaises(ValueError):
                open_agent_session("", name)

    def test_rejects_unsafe_end_user(self):
        with self.assertRaises(ValueError):
            open_agent_session("", "agt_reporter", end_user="a'b")


if __name__ == "__main__":
    unittest.main()
