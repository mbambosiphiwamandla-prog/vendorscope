"""Command line: exit codes, formats and the files it writes."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from vendorscope.cli import main

from .helpers import demo_inventory_path, demo_policy_path, raw_inventory, raw_vendor, write_json


def run(*argv: str):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class AuditCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.inventory = write_json(
            self.folder.name,
            "vendors.json",
            raw_inventory(
                raw_vendor("bad-co", status="terminated"),
                raw_vendor("clean-co"),
            ),
        )
        self.policy_path = write_json(self.folder.name, "policy.json", {})

    def tearDown(self) -> None:
        self.folder.cleanup()

    def test_text_audit(self) -> None:
        code, out, _ = run("audit", "--inventory", self.inventory, "--policy", self.policy_path)
        self.assertEqual(code, 0)
        self.assertIn("bad co", out.lower())

    def test_json_audit_parses(self) -> None:
        code, out, _ = run(
            "audit", "--inventory", self.inventory, "--policy", self.policy_path, "--format", "json"
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["vendors"], 2)

    def test_sarif_audit_parses(self) -> None:
        code, out, _ = run(
            "audit", "--inventory", self.inventory, "--policy", self.policy_path, "--format", "sarif"
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["version"], "2.1.0")

    def test_fail_on_p1(self) -> None:
        code, _, err = run(
            "audit",
            "--inventory",
            self.inventory,
            "--policy",
            self.policy_path,
            "--fail-on",
            "P1",
        )
        self.assertEqual(code, 1)
        self.assertIn("failing", err)

    def test_html_is_written(self) -> None:
        target = os.path.join(self.folder.name, "report.html")
        code, _, _ = run(
            "audit",
            "--inventory",
            self.inventory,
            "--policy",
            self.policy_path,
            "--html",
            target,
        )
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(target))

    def test_missing_file_returns_two(self) -> None:
        code, _, err = run("audit", "--inventory", "/nope/vendors.json")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_invalid_inventory_returns_two(self) -> None:
        broken = write_json(self.folder.name, "broken.json", raw_inventory(raw_vendor(status="paused")))
        code, _, err = run("audit", "--inventory", broken)
        self.assertEqual(code, 2)
        self.assertIn("invalid input", err)


class BlastCommandTests(unittest.TestCase):
    def test_blast_text(self) -> None:
        code, out, _ = run(
            "blast",
            "--vendor",
            "sentinel-support",
            "--discovered",
            "2026-12-18T09:00+02:00",
        )
        self.assertEqual(code, 0)
        self.assertIn("OB-1", out)
        self.assertIn("Khanya Medical Scheme", out)

    def test_blast_json(self) -> None:
        code, out, _ = run(
            "blast",
            "--vendor",
            "sentinel-support",
            "--discovered",
            "2026-12-18T09:00+02:00",
            "--format",
            "json",
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["records"]["total"], 240000 + 180000 + 120000 + 80000)

    def test_unknown_vendor_returns_two(self) -> None:
        code, _, err = run(
            "blast", "--vendor", "ghost-co", "--discovered", "2026-12-18T09:00+02:00"
        )
        self.assertEqual(code, 2)
        self.assertIn("ghost-co", err)

    def test_bad_date_returns_two(self) -> None:
        code, _, err = run(
            "blast", "--vendor", "zola-rewards", "--discovered", "yesterday"
        )
        self.assertEqual(code, 2)
        self.assertIn("ISO 8601", err)


class RevokeCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.folder.name, "state.json")

    def tearDown(self) -> None:
        self.folder.cleanup()

    def test_plan_only_writes_nothing(self) -> None:
        code, out, _ = run("revoke", "--state", self.state)
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(self.state))
        self.assertIn("--apply", out)

    def test_apply_writes_the_state(self) -> None:
        code, _, _ = run("revoke", "--state", self.state, "--apply")
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(self.state))
        with open(self.state, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertTrue(state["applied"])

    def test_verify_fails_while_the_register_is_unchanged(self) -> None:
        run("revoke", "--state", self.state, "--apply")
        code, out, _ = run("verify", "--state", self.state)
        self.assertEqual(code, 1)
        self.assertIn("unconfirmed", out)

    def test_verify_json(self) -> None:
        run("revoke", "--state", self.state, "--apply")
        code, out, _ = run("verify", "--state", self.state, "--format", "json")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["problems"])


class OtherCommandsTests(unittest.TestCase):
    def test_demo_runs(self) -> None:
        code, out, _ = run("demo")
        self.assertEqual(code, 0)
        self.assertIn("BREACH DRILL", out)
        self.assertIn("REVOCATION PLAN", out)

    def test_report_writes_html(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = os.path.join(folder, "out.html")
            code, _, _ = run(
                "report",
                "--out",
                target,
                "--vendor",
                "sentinel-support",
            )
            self.assertEqual(code, 0)
            with open(target, encoding="utf-8") as handle:
                page = handle.read()
            self.assertIn("Breach drill", page)

    def test_harness_command(self) -> None:
        code, out, _ = run("harness", "--quiet")
        self.assertEqual(code, 0)
        self.assertIn("16/16 scenarios passed", out)

    def test_version(self) -> None:
        with self.assertRaises(SystemExit) as caught:
            run("--version")
        self.assertEqual(caught.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
