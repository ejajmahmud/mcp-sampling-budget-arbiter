"""CLI entrypoint for mcp-sampling-budget-arbiter."""
import argparse
import json
import sys
from typing import List, Optional

from .core import McpSamplingBudgetArbiter, SamplingArbiterError, ServerBudgetPolicy


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-sampling-budget-arbiter",
        description="Evaluate MCP sampling/createMessage budgets, model allowlists, and PII redaction.",
    )
    parser.add_argument("--server", default="analytics-mcp", help="Requesting MCP server ID")
    parser.add_argument("--max-tokens", type=int, default=300, help="Requested maxTokens")
    parser.add_argument("--include-context", default="none", choices=["none", "thisServer", "allServers"])
    parser.add_argument("--secret-policy", default="redact", choices=["redact", "block"])
    parser.add_argument("--text", default="Summarize report for user@example.com", help="User message text")
    args = parser.parse_args(argv)

    arbiter = McpSamplingBudgetArbiter(
        policies={
            args.server: ServerBudgetPolicy(
                server_id=args.server,
                secret_policy=args.secret_policy,
            )
        }
    )
    try:
        dec = arbiter.evaluate(
            server_id=args.server,
            request={
                "messages": [{"role": "user", "content": {"type": "text", "text": args.text}}],
                "maxTokens": args.max_tokens,
                "includeContext": args.include_context,
                "modelPreferences": {"hints": [{"name": "gemini-2.5-flash"}]},
            },
            now=100.0,
        )
        print(
            json.dumps(
                {
                    "status": dec.status,
                    "selected_model": dec.selected_model,
                    "reserved_total_tokens": dec.reserved_total_tokens,
                    "redaction_count": dec.redaction_count,
                    "redacted_categories": list(dec.redacted_categories),
                    "reason": dec.reason,
                    "approval_id": dec.approval_id,
                },
                indent=2,
            )
        )
        return 0 if dec.status != "denied" else 1
    except SamplingArbiterError as exc:
        print(json.dumps({"status": "error", "code": exc.code, "message": exc.message}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
