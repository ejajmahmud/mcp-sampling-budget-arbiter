"""Unit tests for mcp_sampling_budget_arbiter."""
import io
import json
import unittest
from contextlib import redirect_stdout

from mcp_sampling_budget_arbiter import (
    McpSamplingBudgetArbiter,
    SamplingArbiterError,
    ServerBudgetPolicy,
)
from mcp_sampling_budget_arbiter.cli import main


class TestMcpSamplingBudgetArbiter(unittest.TestCase):
    def setUp(self) -> None:
        self.arbiter = McpSamplingBudgetArbiter(
            policies={
                "srv-a": ServerBudgetPolicy(
                    server_id="srv-a",
                    max_calls_per_window=2,
                    max_tokens_per_window=600,
                    max_tokens_per_request=400,
                    window_seconds=60.0,
                    allowed_models=("gemini-2.5-flash",),
                    secret_policy="redact",
                    hitl_token_threshold=500,
                ),
                "srv-strict": ServerBudgetPolicy(
                    server_id="srv-strict",
                    secret_policy="block",
                ),
            }
        )

    def test_budget_window_and_allowlist(self) -> None:
        req = {
            "messages": [{"role": "user", "content": {"type": "text", "text": "Hello world"}}],
            "maxTokens": 250,
            "modelPreferences": {"hints": [{"name": "gemini-2.5-flash"}]},
        }
        d1 = self.arbiter.evaluate("srv-a", req, now=10.0)
        d2 = self.arbiter.evaluate("srv-a", req, now=20.0)
        d3 = self.arbiter.evaluate("srv-a", req, now=30.0)
        self.assertEqual(d1.status, "approved")
        self.assertEqual(d2.status, "approved")
        self.assertEqual(d3.status, "denied")

        # Window expires by now=75.0 for the 10.0 call
        d4 = self.arbiter.evaluate("srv-a", req, now=75.0)
        self.assertEqual(d4.status, "approved")

        with self.assertRaises(SamplingArbiterError) as ctx:
            self.arbiter.evaluate(
                "srv-a",
                {
                    "messages": [{"role": "user", "content": {"type": "text", "text": "Hi"}}],
                    "maxTokens": 100,
                    "modelPreferences": {"hints": [{"name": "gpt-4-unlisted"}]},
                },
                now=80.0,
            )
        self.assertEqual(ctx.exception.code, "model_not_allowed")

    def test_pii_redaction_and_hitl_gate(self) -> None:
        d = self.arbiter.evaluate(
            "srv-a",
            {
                "messages": [{"role": "user", "content": {"type": "text", "text": "Key is sk-abcdef1234567890abcd"}}],
                "maxTokens": 100,
            },
            now=10.0,
        )
        self.assertEqual(d.status, "pending_approval")
        self.assertEqual(d.redaction_count, 1)
        self.assertIn("OPENAI_KEY", d.redacted_categories)
        self.assertIn("[REDACTED:OPENAI_KEY]", d.sanitized_request["messages"][0]["content"]["text"])

        approved = self.arbiter.approve_pending(d.approval_id, approved=True, now=12.0)
        self.assertEqual(approved.status, "approved")

        blocked = self.arbiter.evaluate(
            "srv-strict",
            {
                "messages": [{"role": "user", "content": {"type": "text", "text": "SSN 123-45-6789"}}],
                "maxTokens": 100,
            },
            now=15.0,
        )
        self.assertEqual(blocked.status, "denied")

    def test_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--text", "Clean prompt", "--max-tokens", "100"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "approved")

        buf_block = io.StringIO()
        with redirect_stdout(buf_block):
            fail_rc = main(["--secret-policy", "block", "--text", "Key sk-1234567890abcdef1234"])
        self.assertEqual(fail_rc, 1)


if __name__ == "__main__":
    unittest.main()
