"""Tool registry and schema/dispatch boundary for the raw LLM runtime."""

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from talos_wallet.models import OperationFilter
from talos_wallet.tools import inspect_wallet_summary, query_account_operations

__all__ = ["ToolRegistry"]

_KNOWN_TOOLS = frozenset({"inspect_wallet_summary", "query_account_operations"})


def _best_effort_parse_dict(raw_arguments: str) -> dict[str, Any]:
    if not isinstance(raw_arguments, str):
        return {}
    try:
        parsed = json.loads(raw_arguments)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


class ToolRegistry:
    """Thin tool registry bound to a fixed wallet file path.

    Security boundary: the bound wallet path is injected internally by this
    registry and is never exposed as a parameter in any LLM tool schema.
    """

    def __init__(self, wallet_path: str | Path) -> None:
        self._wallet_path = Path(wallet_path)

    def tools_schema(self) -> list[dict[str, Any]]:
        """Return OpenAI-compatible function tool schemas for allowed tools only."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "inspect_wallet_summary",
                    "description": (
                        "Return a strictly redacted security posture summary of the "
                        "bound wallet, including desktop app version, device posture, "
                        "risky settings, and account summaries identified by opaque "
                        "account_ref handles. Call this first before querying operations."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "query_account_operations",
                    "description": (
                        "Query bounded, redacted operations for a single account "
                        "identified by account_ref. Supports filtering by op_type, "
                        "block height range, extra metadata presence, max_value_sat, "
                        "and limit (1..50)."
                    ),
                    "parameters": OperationFilter.model_json_schema(),
                },
            },
        ]

    def dispatch(
        self,
        tool_name: str,
        raw_arguments: str,
    ) -> tuple[str, Literal["ok", "tool_error"], str | None, dict[str, Any]]:
        """Validate arguments and dispatch a tool call against the bound wallet.

        Error policy:
        - Unknown tool name, invalid/non-dict JSON arguments, unexpected arguments
          on inspect_wallet_summary, and Pydantic ValidationError on OperationFilter
          return a JSON error observation with status="tool_error".
        - WalletParseError from parsers/tools is never caught and propagates
          immediately (fail-fast).
        """
        if tool_name not in _KNOWN_TOOLS:
            error_message = f"Unknown tool: {tool_name}"
            return (
                json.dumps({"error": error_message}),
                "tool_error",
                error_message,
                _best_effort_parse_dict(raw_arguments),
            )

        if not isinstance(raw_arguments, str):
            error_message = (
                f"Tool arguments for {tool_name} must be a JSON object string"
            )
            return (
                json.dumps({"error": error_message}),
                "tool_error",
                error_message,
                {},
            )

        try:
            parsed = json.loads(raw_arguments)
        except json.JSONDecodeError as exc:
            error_message = f"Invalid JSON arguments for {tool_name}: {exc}"
            return (
                json.dumps({"error": error_message}),
                "tool_error",
                error_message,
                {},
            )

        if not isinstance(parsed, dict):
            error_message = f"Tool arguments for {tool_name} must be a JSON object"
            return (
                json.dumps({"error": error_message}),
                "tool_error",
                error_message,
                {},
            )

        if tool_name == "inspect_wallet_summary":
            if parsed:
                unexpected = ", ".join(sorted(str(key) for key in parsed))
                error_message = (
                    f"Unexpected arguments for inspect_wallet_summary: {unexpected}"
                )
                return (
                    json.dumps({"error": error_message}),
                    "tool_error",
                    error_message,
                    parsed,
                )

            summary = inspect_wallet_summary(self._wallet_path)
            return summary.model_dump_json(), "ok", None, parsed

        try:
            operation_filter = OperationFilter.model_validate(parsed)
        except ValidationError as exc:
            error_message = str(exc)
            return (
                json.dumps(
                    {
                        "error": "Invalid arguments for query_account_operations",
                        "details": error_message,
                    }
                ),
                "tool_error",
                error_message,
                parsed,
            )

        query_result = query_account_operations(self._wallet_path, operation_filter)
        return query_result.model_dump_json(), "ok", None, parsed
