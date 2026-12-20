import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from plan_privilege_check import check_plan, scope_within  # noqa: E402

NOW = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


def plan(grants, steps):
    return {"id": "t", "granted_privileges": grants, "steps": steps}


class ScopeWithinTests(unittest.TestCase):
    def test_star_covers_anything(self):
        self.assertTrue(scope_within("/etc/passwd", "*"))

    def test_path_under_grant(self):
        self.assertTrue(scope_within("reports/q4.csv", "reports/"))

    def test_sibling_path_not_covered(self):
        self.assertFalse(scope_within("reports-secret/x", "reports/"))

    def test_scoped_request_needs_scoped_grant(self):
        self.assertFalse(scope_within("reports/q4.csv", None))


class CheckPlanTests(unittest.TestCase):
    def test_confined_plan_passes(self):
        report = check_plan(plan(
            [{"name": "files.read", "scope": "reports/"}],
            [{"id": "read", "privileges": [
                {"name": "files.read", "scope": "reports/q4.csv"}]}],
        ), now=NOW)
        self.assertEqual(report["verdict"], "CONFINED")
        self.assertEqual(report["blockers"], 0)

    def test_ungranted_privilege_blocks(self):
        report = check_plan(plan([], [{"id": "s", "privileges": ["files.read"]}]),
                            now=NOW)
        self.assertEqual(report["verdict"], "ESCALATION")
        self.assertEqual(report["findings"][0]["code"], "ungranted")

    def test_scope_widening_blocks(self):
        report = check_plan(plan(
            [{"name": "files.read", "scope": "reports/"}],
            [{"id": "s", "privileges": [
                {"name": "files.read", "scope": "/etc/passwd"}]}],
        ), now=NOW)
        self.assertEqual(report["findings"][0]["code"], "scope-widening")

    def test_expired_grant_blocks(self):
        report = check_plan(plan(
            [{"name": "mail.send", "scope": "team@example.com",
              "expires_at": "2026-12-01T00:00:00Z"}],
            [{"id": "s", "gated": True, "privileges": [
                {"name": "mail.send", "scope": "team@example.com"}]}],
        ), now=NOW)
        self.assertEqual(report["findings"][0]["code"], "expired-grant")

    def test_live_grant_does_not_block(self):
        report = check_plan(plan(
            [{"name": "mail.send", "scope": "team@example.com",
              "expires_at": "2026-12-31T00:00:00Z"}],
            [{"id": "s", "gated": True, "privileges": [
                {"name": "mail.send", "scope": "team@example.com"}]}],
        ), now=NOW)
        self.assertEqual(report["verdict"], "CONFINED")

    def test_ungated_sensitive_blocks(self):
        report = check_plan(plan(
            [{"name": "files.delete", "scope": "reports/"}],
            [{"id": "s", "privileges": [
                {"name": "files.delete", "scope": "reports/old.csv"}]}],
        ), now=NOW)
        self.assertEqual(report["findings"][0]["code"], "ungated-sensitive")

    def test_gated_sensitive_passes(self):
        report = check_plan(plan(
            [{"name": "files.delete", "scope": "reports/"}],
            [{"id": "s", "gated": True, "privileges": [
                {"name": "files.delete", "scope": "reports/old.csv"}]}],
        ), now=NOW)
        self.assertEqual(report["verdict"], "CONFINED")

    def test_delegation_escalation_blocks(self):
        report = check_plan(plan(
            [{"name": "files.read", "scope": "reports/"},
             {"name": "files.delete", "scope": "reports/"}],
            [{"id": "parent", "privileges": [
                {"name": "files.read", "scope": "reports/"}]},
             {"id": "child", "parent_step": "parent", "gated": True,
              "privileges": [
                  {"name": "files.delete", "scope": "reports/old.csv"}]}],
        ), now=NOW)
        codes = [f["code"] for f in report["findings"]]
        self.assertIn("delegation-escalation", codes)

    def test_delegation_subset_passes(self):
        report = check_plan(plan(
            [{"name": "files.read", "scope": "reports/"}],
            [{"id": "parent", "privileges": [
                {"name": "files.read", "scope": "reports/"}]},
             {"id": "child", "parent_step": "parent", "privileges": [
                 {"name": "files.read", "scope": "reports/q4.csv"}]}],
        ), now=NOW)
        self.assertEqual(report["verdict"], "CONFINED")

    def test_unknown_parent_blocks(self):
        report = check_plan(plan(
            [{"name": "files.read", "scope": "reports/"}],
            [{"id": "child", "parent_step": "ghost", "privileges": [
                {"name": "files.read", "scope": "reports/q4.csv"}]}],
        ), now=NOW)
        self.assertIn("unknown-parent",
                      [f["code"] for f in report["findings"]])

    def test_unused_grant_warns_but_passes(self):
        report = check_plan(plan(
            [{"name": "files.read", "scope": "reports/"},
             {"name": "db.read", "scope": "analytics"}],
            [{"id": "s", "privileges": [
                {"name": "files.read", "scope": "reports/q4.csv"}]}],
        ), now=NOW)
        self.assertEqual(report["verdict"], "CONFINED")
        self.assertEqual(report["unused_grants"], ["db.read"])
        self.assertEqual(report["warnings"], 1)

    def test_bare_string_privileges(self):
        report = check_plan(plan(["files.read"],
                                 [{"id": "s", "privileges": ["files.read"]}]),
                            now=NOW)
        self.assertEqual(report["verdict"], "CONFINED")


if __name__ == "__main__":
    unittest.main()
