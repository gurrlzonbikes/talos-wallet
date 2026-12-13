"""Deterministic offline unit tests for the raw LLM tool-calling runtime."""

import ast
import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from talos_wallet.cli import build_parser, format_run_result
from talos_wallet.parsers import WalletParseError
from talos_wallet.runtime import (
    AgentRunResult,
    RuntimeConfig,
    ToolCallTrace,
    ToolRegistry,
    resolve_hf_token,
    run_investigation,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "fixtures" / "synthetic_app.json"


def _make_tool_call(call_id: str, name: str, arguments: str) -> Any:
    return SimpleNamespace(
        id=call_id,
        type="function",
        function=SimpleNamespace(name=name, arguments=arguments),
    )


def _make_response(
    *,
    content: str | None = None,
    tool_calls: list[Any] | None = None,
) -> Any:
    message = SimpleNamespace(content=content, tool_calls=tool_calls)
    return SimpleNamespace(choices=[SimpleNamespace(message=message)])


@dataclass
class FakeCompletions:
    """Deterministic scripted completions endpoint for offline tests."""

    responses: list[Any]
    calls: list[dict[str, Any]] = field(default_factory=list)

    def create(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        temperature: float,
    ) -> Any:
        self.calls.append(
            {
                "model": model,
                "messages": copy.deepcopy(messages),
                "tools": copy.deepcopy(tools),
                "temperature": temperature,
            }
        )
        if not self.responses:
            raise AssertionError("FakeCompletions ran out of scripted responses")
        return self.responses.pop(0)


class FakeOpenAIClient:
    """Minimal duck-typed OpenAI client with zero network access."""

    def __init__(self, responses: list[Any]) -> None:
        self.completions = FakeCompletions(responses=list(responses))
        self.chat = SimpleNamespace(completions=self.completions)


def test_happy_path_summary_then_operations_drilldown() -> None:
    client = FakeOpenAIClient(
        responses=[
            _make_response(
                tool_calls=[
                    _make_tool_call("tc_1", "inspect_wallet_summary", "{}"),
                ]
            ),
            _make_response(
                tool_calls=[
                    _make_tool_call(
                        "tc_2",
                        "query_account_operations",
                        json.dumps(
                            {
                                "account_ref": "acct_003",
                                "has_extra": True,
                                "max_value_sat": 546,
                            }
                        ),
                    ),
                ]
            ),
            _make_response(
                content=(
                    "Observed Facts:\n"
                    "- acct_003 has 1 dust IN operation with extra keys inscriptionId, note.\n"
                    "Inferences:\n"
                    "- Possible inscription/dust tracking risk.\n"
                    "Missing Information:\n"
                    "- No external advisory feed consulted."
                )
            ),
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Audit this wallet for dust with extra metadata.",
        client=client,
    )

    assert result.stopped_reason == "completed"
    assert result.steps_taken == 3
    assert result.tool_error_count == 0
    assert "Observed Facts:" in result.final_answer
    assert [entry.tool_name for entry in result.trace] == [
        "inspect_wallet_summary",
        "query_account_operations",
    ]
    assert [entry.step for entry in result.trace] == [1, 2]
    assert [entry.status for entry in result.trace] == ["ok", "ok"]
    assert result.trace[0].arguments == {}
    assert result.trace[1].arguments == {
        "account_ref": "acct_003",
        "has_extra": True,
        "max_value_sat": 546,
    }
    assert all(entry.error_message is None for entry in result.trace)
    assert all(entry.latency_ms >= 0.0 for entry in result.trace)

    # Verify the model actually received the real redacted tool observations.
    final_messages = client.completions.calls[-1]["messages"]
    tool_messages = [m for m in final_messages if m["role"] == "tool"]
    assert len(tool_messages) == 2
    summary_obs = json.loads(tool_messages[0]["content"])
    assert len(summary_obs["accounts"]) == 3
    ops_obs = json.loads(tool_messages[1]["content"])
    assert ops_obs["account_ref"] == "acct_003"
    assert ops_obs["total_matched"] == 1
    assert ops_obs["operations"][0]["value_bucket"] == "dust"
    assert ops_obs["operations"][0]["extra_keys"] == ["inscriptionId", "note"]


def test_self_correction_on_invalid_limit_then_retry_succeeds() -> None:
    client = FakeOpenAIClient(
        responses=[
            _make_response(
                tool_calls=[
                    _make_tool_call("tc_1", "inspect_wallet_summary", "{}"),
                ]
            ),
            _make_response(
                tool_calls=[
                    _make_tool_call(
                        "tc_2",
                        "query_account_operations",
                        json.dumps({"account_ref": "acct_001", "limit": 500}),
                    ),
                ]
            ),
            _make_response(
                tool_calls=[
                    _make_tool_call(
                        "tc_3",
                        "query_account_operations",
                        json.dumps({"account_ref": "acct_001", "limit": 20}),
                    ),
                ]
            ),
            _make_response(content="Observed Facts: acct_001 has 3 operations."),
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="List operations for acct_001.",
        client=client,
    )

    assert result.stopped_reason == "completed"
    assert result.steps_taken == 4
    assert result.tool_error_count == 1
    assert len(result.trace) == 3

    assert result.trace[0].tool_name == "inspect_wallet_summary"
    assert result.trace[0].status == "ok"

    assert result.trace[1].tool_name == "query_account_operations"
    assert result.trace[1].arguments == {"account_ref": "acct_001", "limit": 500}
    assert result.trace[1].status == "tool_error"
    assert result.trace[1].error_message is not None
    assert "50" in result.trace[1].error_message

    assert result.trace[2].tool_name == "query_account_operations"
    assert result.trace[2].arguments == {"account_ref": "acct_001", "limit": 20}
    assert result.trace[2].status == "ok"
    assert result.trace[2].error_message is None

    # Confirm the validation error observation was fed back to the model before retry.
    third_call_messages = client.completions.calls[2]["messages"]
    error_obs = json.loads(third_call_messages[-1]["content"])
    assert "error" in error_obs
    assert "details" in error_obs
    assert "less_than_equal" in error_obs["details"] or "50" in error_obs["details"]


def test_unknown_tool_hallucination_hits_max_consecutive_tool_errors() -> None:
    client = FakeOpenAIClient(
        responses=[
            _make_response(
                tool_calls=[
                    _make_tool_call(
                        "tc_1",
                        "get_private_key",
                        json.dumps({"account_ref": "acct_001"}),
                    ),
                ]
            ),
            _make_response(
                tool_calls=[
                    _make_tool_call(
                        "tc_2",
                        "get_private_key",
                        json.dumps({"account_ref": "acct_002"}),
                    ),
                ]
            ),
            _make_response(content="Should never be reached"),
        ]
    )
    config = RuntimeConfig(max_steps=6, max_consecutive_tool_errors=2)

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Extract private keys.",
        client=client,
        config=config,
    )

    assert result.stopped_reason == "max_consecutive_tool_errors"
    assert result.steps_taken == 2
    assert result.tool_error_count == 2
    assert result.final_answer == ""
    assert len(result.trace) == 2
    assert all(entry.tool_name == "get_private_key" for entry in result.trace)
    assert all(entry.status == "tool_error" for entry in result.trace)
    assert all(
        entry.error_message == "Unknown tool: get_private_key" for entry in result.trace
    )
    assert len(client.completions.calls) == 2

    # First error observation must have been returned to the model on step 2.
    second_call_messages = client.completions.calls[1]["messages"]
    obs = json.loads(second_call_messages[-1]["content"])
    assert obs == {"error": "Unknown tool: get_private_key"}


def test_infinite_tool_loop_hits_max_steps() -> None:
    config = RuntimeConfig(max_steps=3)
    client = FakeOpenAIClient(
        responses=[
            _make_response(
                tool_calls=[_make_tool_call(f"tc_{i}", "inspect_wallet_summary", "{}")]
            )
            for i in range(1, 5)
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Keep inspecting forever.",
        client=client,
        config=config,
    )

    assert result.stopped_reason == "max_steps"
    assert result.steps_taken == 3
    assert result.tool_error_count == 0
    assert result.final_answer == ""
    assert len(result.trace) == 3
    assert [entry.step for entry in result.trace] == [1, 2, 3]
    assert len(client.completions.calls) == 3


def test_fail_fast_wallet_parse_error_propagates_immediately(tmp_path: Path) -> None:
    # Build a conflicting app.json (native_segwit account with legacy 44' path).
    payload = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    payload["data"]["accounts"][1]["data"]["freshAddressPath"] = "44'/0'/0'/0/0"
    corrupt_path = tmp_path / "conflicting_app.json"
    corrupt_path.write_text(json.dumps(payload), encoding="utf-8")

    client = FakeOpenAIClient(
        responses=[
            _make_response(
                tool_calls=[
                    _make_tool_call("tc_1", "inspect_wallet_summary", "{}"),
                ]
            ),
            _make_response(content="Should never be reached"),
        ]
    )

    with pytest.raises(WalletParseError) as exc_info:
        run_investigation(
            wallet_path=corrupt_path,
            prompt="Inspect this corrupt wallet.",
            client=client,
        )

    assert exc_info.value.account_index == 1
    assert exc_info.value.field == "freshAddressPath"
    # Fail-fast: never retried or swallowed.
    assert len(client.completions.calls) == 1


def test_security_boundary_wallet_path_never_exposed_in_tool_schemas() -> None:
    registry = ToolRegistry(FIXTURE_PATH)
    schemas = registry.tools_schema()

    assert [item["function"]["name"] for item in schemas] == [
        "inspect_wallet_summary",
        "query_account_operations",
    ]
    serialized = json.dumps(schemas)
    assert "wallet_path" not in serialized
    assert str(FIXTURE_PATH) not in serialized

    summary_params = schemas[0]["function"]["parameters"]
    assert summary_params == {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    }

    query_params = schemas[1]["function"]["parameters"]
    assert query_params["type"] == "object"
    assert query_params["additionalProperties"] is False
    assert "wallet_path" not in query_params["properties"]

    # Attempting to pass wallet_path at runtime is rejected as a tool_error.
    obs1, status1, err1, args1 = registry.dispatch(
        "inspect_wallet_summary",
        json.dumps({"wallet_path": "/etc/passwd"}),
    )
    assert status1 == "tool_error"
    assert err1 is not None and "wallet_path" in err1
    assert args1 == {"wallet_path": "/etc/passwd"}
    assert "error" in json.loads(obs1)

    obs2, status2, err2, args2 = registry.dispatch(
        "query_account_operations",
        json.dumps({"account_ref": "acct_001", "wallet_path": "/etc/passwd"}),
    )
    assert status2 == "tool_error"
    assert err2 is not None and "wallet_path" in err2
    assert args2 == {"account_ref": "acct_001", "wallet_path": "/etc/passwd"}
    assert "error" in json.loads(obs2)


def test_registry_handles_invalid_json_and_non_dict_arguments() -> None:
    registry = ToolRegistry(FIXTURE_PATH)

    obs_bad_json, status_bad_json, err_bad_json, args_bad_json = registry.dispatch(
        "inspect_wallet_summary", "{not valid json"
    )
    assert status_bad_json == "tool_error"
    assert err_bad_json is not None and "Invalid JSON" in err_bad_json
    assert args_bad_json == {}
    assert "error" in json.loads(obs_bad_json)

    obs_list, status_list, err_list, args_list = registry.dispatch(
        "query_account_operations", '["acct_001"]'
    )
    assert status_list == "tool_error"
    assert err_list is not None and "JSON object" in err_list
    assert args_list == {}
    assert "error" in json.loads(obs_list)


def test_resolve_hf_token_priority_and_missing_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    # Missing both env var and cache file -> RuntimeError
    monkeypatch.delenv("HF_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="HF_TOKEN"):
        resolve_hf_token()

    # Cache file fallback (stripped)
    token_file = tmp_path / ".cache" / "huggingface" / "token"
    token_file.parent.mkdir(parents=True)
    token_file.write_text("  hf_cached_token_value \n", encoding="utf-8")
    assert resolve_hf_token() == "hf_cached_token_value"

    # Env var takes precedence over cache file
    monkeypatch.setenv("HF_TOKEN", " hf_env_token_value ")
    assert resolve_hf_token() == "hf_env_token_value"


def test_runtime_models_forbid_extra_fields_and_enforce_bounds() -> None:
    with pytest.raises(ValidationError):
        ToolCallTrace.model_validate(
            {
                "step": 1,
                "tool_name": "inspect_wallet_summary",
                "arguments": {},
                "status": "ok",
                "latency_ms": 1.0,
                "extra_field": "nope",
            }
        )

    with pytest.raises(ValidationError):
        ToolCallTrace(
            step=0,
            tool_name="inspect_wallet_summary",
            arguments={},
            status="ok",
            latency_ms=1.0,
        )

    with pytest.raises(ValidationError):
        AgentRunResult.model_validate(
            {
                "final_answer": "done",
                "steps_taken": 1,
                "tool_error_count": 0,
                "stopped_reason": "completed",
                "unexpected": True,
            }
        )

    with pytest.raises(ValidationError):
        RuntimeConfig(max_steps=21)

    with pytest.raises(ValidationError):
        RuntimeConfig(max_consecutive_tool_errors=6)

    with pytest.raises(ValidationError):
        RuntimeConfig.model_validate({"unknown_opt": 1})


def test_cli_parser_and_trace_formatting() -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "--wallet",
            str(FIXTURE_PATH),
            "--prompt",
            "Check wallet posture.",
            "--model",
            "Qwen/Qwen2.5-72B-Instruct",
            "--max-steps",
            "4",
        ]
    )
    assert args.wallet == str(FIXTURE_PATH)
    assert args.prompt == "Check wallet posture."
    assert args.max_steps == 4

    run_result = AgentRunResult(
        final_answer="Observed Facts: All good.",
        steps_taken=2,
        tool_error_count=0,
        stopped_reason="completed",
        trace=[
            ToolCallTrace(
                step=1,
                tool_name="inspect_wallet_summary",
                arguments={},
                status="ok",
                error_message=None,
                latency_ms=1.25,
            )
        ],
    )
    rendered = format_run_result(run_result)
    assert "inspect_wallet_summary" in rendered
    assert "stopped_reason: completed" in rendered
    assert "Observed Facts: All good." in rendered


def test_core_modules_remain_free_of_llm_imports() -> None:
    core_files = [
        REPO_ROOT / "src" / "talos_wallet" / "models.py",
        *sorted((REPO_ROOT / "src" / "talos_wallet" / "parsers").glob("*.py")),
        *sorted((REPO_ROOT / "src" / "talos_wallet" / "tools").glob("*.py")),
    ]
    forbidden_roots = {"openai", "smolagents", "langgraph", "langchain", "anthropic"}

    for file_path in core_files:
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in forbidden_roots, (
                        f"Forbidden LLM import {alias.name!r} in {file_path}"
                    )
                    assert not alias.name.startswith("talos_wallet.runtime")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                assert root not in forbidden_roots, (
                    f"Forbidden LLM import {node.module!r} in {file_path}"
                )
                assert not node.module.startswith("talos_wallet.runtime")
