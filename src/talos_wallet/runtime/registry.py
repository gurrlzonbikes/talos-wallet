"""Tool registry and schema/dispatch boundary for the raw LLM runtime."""

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from talos_wallet.models import (
    AdvisoryQuery,
    OperationFilter,
    ReleaseNotesQuery,
    TokenApprovalQuery,
)
from talos_wallet.tools import (
    get_release_notes,
    inspect_token_approvals,
    inspect_wallet_summary,
    lookup_advisories,
    query_account_operations,
)

__all__ = [
    "DEFAULT_ADVISORIES_PATH",
    "DEFAULT_RELEASE_NOTES_PATH",
    "ToolRegistry",
]

_DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parents[3] / "fixtures"
DEFAULT_ADVISORIES_PATH = _DEFAULT_FIXTURES_DIR / "synthetic_advisories.json"
DEFAULT_RELEASE_NOTES_PATH = _DEFAULT_FIXTURES_DIR / "synthetic_release_notes.json"

_KNOWN_TOOLS = frozenset(
    {
        "inspect_wallet_summary",
        "query_account_operations",
        "inspect_token_approvals",
        "lookup_advisories",
        "get_release_notes",
    }
)


def _best_effort_parse_dict(raw_arguments: str) -> dict[str, Any]:
    if not isinstance(raw_arguments, str):
        return {}
    try:
        parsed = json.loads(raw_arguments)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


class ToolRegistry:
    """Thin tool registry bound to fixed local data file paths.

    Security boundary: bound file paths (wallet, advisories, release notes) are
    injected internally by this registry and are never exposed as parameters in
    any LLM tool schema.
    """

    def __init__(
        self,
        wallet_path: str | Path,
        advisories_path: str | Path | None = None,
        release_notes_path: str | Path | None = None,
    ) -> None:
        self._wallet_path = Path(wallet_path)
        self._advisories_path = (
            Path(advisories_path)
            if advisories_path is not None
            else DEFAULT_ADVISORIES_PATH
        )
        self._release_notes_path = (
            Path(release_notes_path)
            if release_notes_path is not None
            else DEFAULT_RELEASE_NOTES_PATH
        )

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
                        "account_ref handles. Call this first before drilling down."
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
            {
                "type": "function",
                "function": {
                    "name": "inspect_token_approvals",
                    "description": (
                        "Inspect redacted EVM/ERC-20 token approvals for a single "
                        "account identified by account_ref, including spender labels, "
                        "spender tags, unlimited-allowance flags, and risk flags. "
                        "Whenever any approval returns a spender_tag, always follow "
                        "up with lookup_advisories(spender_tag=...) to verify whether "
                        "that spender is known-compromised."
                    ),
                    "parameters": TokenApprovalQuery.model_json_schema(),
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "lookup_advisories",
                    "description": (
                        "Search threat-intelligence advisories filtered by component, "
                        "currency_id, failure_class, or spender_tag. Canonical "
                        "component names: Bitcoin, nanoX-SE, DesktopApp, EVM-DeFi, "
                        "WalletPosture. Pass installed_version to compute "
                        "deterministic semver version_affected evaluation."
                    ),
                    "parameters": AdvisoryQuery.model_json_schema(),
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_release_notes",
                    "description": (
                        "Retrieve unstructured release notes for a component to "
                        "inspect for silent security patches. Canonical component "
                        "names: Bitcoin, nanoX-SE, DesktopApp, EVM-DeFi, "
                        "WalletPosture. Pass since_version (the wallet's installed "
                        "version) to inspect all newer releases for silent security "
                        "patches; use version only for one exact release."
                    ),
                    "parameters": ReleaseNotesQuery.model_json_schema(),
                },
            },
        ]

    def dispatch(
        self,
        tool_name: str,
        raw_arguments: str,
    ) -> tuple[str, Literal["ok", "tool_error"], str | None, dict[str, Any]]:
        """Validate arguments and dispatch a tool call against bound data sources.

        Error policy:
        - Unknown tool name, invalid/non-dict JSON arguments, unexpected arguments
          on inspect_wallet_summary, Pydantic ValidationError, and ValueError
          (e.g. invalid installed_version) return a JSON error observation with
          status="tool_error".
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

        if tool_name == "query_account_operations":
            try:
                operation_filter = OperationFilter.model_validate(parsed)
            except ValidationError as exc:
                return self._tool_error(tool_name, str(exc), parsed)

            query_result = query_account_operations(self._wallet_path, operation_filter)
            return query_result.model_dump_json(), "ok", None, parsed

        if tool_name == "inspect_token_approvals":
            try:
                approval_query = TokenApprovalQuery.model_validate(parsed)
            except ValidationError as exc:
                return self._tool_error(tool_name, str(exc), parsed)

            approval_result = inspect_token_approvals(
                self._wallet_path, approval_query.account_ref
            )
            return approval_result.model_dump_json(), "ok", None, parsed

        if tool_name == "lookup_advisories":
            try:
                advisory_query = AdvisoryQuery.model_validate(parsed)
                advisory_result = lookup_advisories(
                    self._advisories_path, advisory_query
                )
            except (ValidationError, ValueError) as exc:
                return self._tool_error(tool_name, str(exc), parsed)

            return advisory_result.model_dump_json(), "ok", None, parsed

        try:
            release_notes_query = ReleaseNotesQuery.model_validate(parsed)
            release_notes_result = get_release_notes(
                self._release_notes_path, release_notes_query
            )
        except (ValidationError, ValueError) as exc:
            return self._tool_error(tool_name, str(exc), parsed)

        return release_notes_result.model_dump_json(), "ok", None, parsed

    @staticmethod
    def _tool_error(
        tool_name: str,
        error_message: str,
        parsed: dict[str, Any],
    ) -> tuple[str, Literal["ok", "tool_error"], str | None, dict[str, Any]]:
        return (
            json.dumps(
                {
                    "error": f"Invalid arguments for {tool_name}",
                    "details": error_message,
                }
            ),
            "tool_error",
            error_message,
            parsed,
        )
