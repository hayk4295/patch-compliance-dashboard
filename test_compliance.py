from datetime import date
import json
from pathlib import Path
import subprocess
import sys
import unittest

from patch_compliance import evaluate, html, load_inventory, load_policy, read_bounded

ROOT = Path(__file__).resolve().parent
AS_OF = date(2026, 12, 14)


class ComplianceTest(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(read_bounded(ROOT/"policy.json"))
        self.inventory = load_inventory(read_bounded(ROOT/"inventory.csv"))

    def test_example_statuses(self):
        report = evaluate(self.policy, self.inventory, AS_OF)
        self.assertEqual([report[k] for k in ("compliant", "noncompliant", "unknown")], [1, 1, 2])
        self.assertEqual(report["compliance_percent_known"], 50)
        self.assertEqual(report["devices"][0]["pending"], ["KB-DEMO-002"])
        self.assertEqual(report["devices"][1]["missing_due"], ["KB-DEMO-001"])

    def test_due_date_and_stale_boundary(self):
        devices = [("x", "Windows demo", date(2026,12,13), {"KB-DEMO-001"}),
                   ("future", "Windows demo", date(2026,12,21), set())]
        report = evaluate(self.policy, devices, date(2026,12,20))
        by_id = {r["asset_id"]: r for r in report["devices"]}
        self.assertEqual(by_id["x"]["missing_due"], ["KB-DEMO-002"])
        self.assertEqual(by_id["future"]["reasons"], ["inventory_is_future_dated"])

    def test_invalid_inputs(self):
        self.assertRaisesRegex(ValueError, "duplicate asset", load_inventory,
            "asset_id,platform,observed_on,installed_patches\na,p,2026-01-01,\na,p,2026-01-02,\n")
        self.assertRaisesRegex(ValueError, "platform needs", load_policy,
            '{"max_inventory_age_days":7,"platforms":{"p":[]}}')

    def test_html_escapes_local_values(self):
        result = evaluate(self.policy, [("<strong>test</strong>", "Windows demo", AS_OF, set())], AS_OF)
        rendered = html(result)
        self.assertIn("&lt;strong&gt;test&lt;/strong&gt;", rendered)
        self.assertNotIn("<strong>test</strong>", rendered)

    def test_cli_json_and_exit_status(self):
        args = [sys.executable, str(ROOT/"patch_compliance.py"), str(ROOT/"policy.json"),
                str(ROOT/"inventory.csv"), "--as-of", "2026-12-14",
                "--format", "json", "--fail-on", "noncompliant"]
        run = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(json.loads(run.stdout)["noncompliant"], 1)
