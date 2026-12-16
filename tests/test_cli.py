"""CLI integration tests for `python -m agent_governance`."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_governance.cli import main


class CLITests(unittest.TestCase):
    def _run_cli(self, state_file: Path, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--state-file", str(state_file), "--json", *args])
        return code, buf.getvalue()

    def test_cli_end_to_end_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            state_file = Path(tmp_dir) / "portal.json"

            code, out = self._run_cli(state_file, "init-demo")
            self.assertEqual(code, 0)
            summary = json.loads(out)
            self.assertEqual(summary["total_agents"], 5)

            code, out = self._run_cli(
                state_file,
                "agents",
                "register",
                "--id",
                "mcp-ci-runner",
                "--name",
                "CI Runner MCP",
                "--namespace",
                "gitlab/runners",
                "--owner",
                "ci-team",
                "--protocol",
                "mcp",
                "--trust-tier",
                "verified",
                "--mcp-scopes",
                "read:pipeline,write:job_log",
                "--mcp-attested",
            )
            self.assertEqual(code, 0)
            registered = json.loads(out)
            self.assertEqual(registered["agent_id"], "mcp-ci-runner")

            code, out = self._run_cli(
                state_file,
                "policies",
                "add",
                "--id",
                "POL-CI-1",
                "--name",
                "Allow CI Runner read pipeline",
                "--namespace",
                "gitlab/*",
                "--agent",
                "mcp-ci-*",
                "--protocol",
                "mcp",
                "--action",
                "read:pipeline",
                "--resource",
                "pipeline:*",
                "--environment",
                "production",
                "--effect",
                "allow",
            )
            self.assertEqual(code, 0)

            code, out = self._run_cli(
                state_file,
                "policies",
                "evaluate",
                "--agent",
                "mcp-ci-runner",
                "--protocol",
                "mcp",
                "--action",
                "read:pipeline",
                "--resource",
                "pipeline:1234",
                "--environment",
                "production",
            )
            self.assertEqual(code, 0)
            decision = json.loads(out)
            self.assertTrue(decision["allowed"])
            self.assertEqual(decision["matched_policy_id"], "POL-CI-1")

            code, out = self._run_cli(
                state_file,
                "incidents",
                "report",
                "--id",
                "INC-CLI-1",
                "--title",
                "Unexpected egress call",
                "--agent",
                "mcp-ci-runner",
                "--protocol",
                "mcp",
                "--category",
                "secret_exfiltration",
                "--severity",
                "critical",
                "--summary",
                "Attempted outbound webhook to unknown host.",
            )
            self.assertEqual(code, 0)
            incident = json.loads(out)
            self.assertTrue(incident["auto_quarantined"])

            # Verify quarantined agent is now blocked
            code, out = self._run_cli(
                state_file,
                "policies",
                "evaluate",
                "--agent",
                "mcp-ci-runner",
                "--protocol",
                "mcp",
                "--action",
                "read:pipeline",
                "--resource",
                "pipeline:1234",
                "--environment",
                "production",
            )
            self.assertEqual(code, 0)
            blocked = json.loads(out)
            self.assertFalse(blocked["allowed"])


if __name__ == "__main__":
    unittest.main()
