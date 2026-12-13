"""High-signal offline tests for the raw LLM tool-calling runtime and tool boundary."""

import copy
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from talos_wallet.parsers import WalletParseError
from talos_wallet.runtime import (
    SYSTEM_PROMPT,
    RuntimeConfig,
    ToolRegistry,
    resolve_hf_token,
    run_investigation,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "fixtures" / "synthetic_app.json"


def _tc(call_id: str, name: str, args: dict[str, Any] | str = "{}") -> Any:
    raw_args = args if isinstance(args, str) else json.dumps(args)
    return SimpleNamespace(
        id=call_id,
        type="function",
        function=SimpleNamespace(name=name, arguments=raw_args),
    )


def _resp(
    *,
    content: str | None = None,
    tool_calls: list[Any] | None = None,
    finish_reason: str | None = None,
    usage: tuple[int, int, int] | None = None,
) -> Any:
    choice = SimpleNamespace(
        message=SimpleNamespace(content=content, tool_calls=tool_calls),
        finish_reason=finish_reason,
    )
    if usage is None:
        return SimpleNamespace(choices=[choice])
    prompt_t, comp_t, total_t = usage
    return SimpleNamespace(
        choices=[choice],
        usage=SimpleNamespace(
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=total_t,
        ),
    )


@dataclass
class FakeCompletions:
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
    def __init__(self, responses: list[Any]) -> None:
        self.completions = FakeCompletions(responses=list(responses))
        self.chat = SimpleNamespace(completions=self.completions)


def test_happy_path_summary_then_operations_drilldown() -> None:
    client = FakeOpenAIClient(
        [
            _resp(
                tool_calls=[_tc("tc_1", "inspect_wallet_summary")],
                finish_reason="tool_calls",
                usage=(300, 25, 325),
            ),
            _resp(
                tool_calls=[
                    _tc(
                        "tc_2",
                        "query_account_operations",
                        {
                            "account_ref": "acct_003",
                            "has_extra": True,
                            "max_value_sat": 546,
                        },
                    )
                ],
                finish_reason="tool_calls",
                usage=(500, 35, 535),
            ),
            _resp(
                content="Observed Facts: acct_003 has 1 dust IN op with extra keys.",
                finish_reason="stop",
                usage=(650, 90, 740),
            ),
        ]
    )
    config = RuntimeConfig(model="test/model", base_url="https://example.invalid/v1")

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Audit dust with extra metadata.",
        client=client,
        config=config,
    )

    assert result.stopped_reason == "completed"
    assert (result.steps_taken, result.tool_error_count) == (3, 0)
    assert [e.tool_name for e in result.trace] == [
        "inspect_wallet_summary",
        "query_account_operations",
    ]
    assert [e.status for e in result.trace] == ["ok", "ok"]

    # Verify the model received real redacted tool observations.
    tool_msgs = [
        m for m in client.completions.calls[-1]["messages"] if m["role"] == "tool"
    ]
    assert len(tool_msgs) == 2
    assert len(json.loads(tool_msgs[0]["content"])["accounts"]) == 4
    ops_obs = json.loads(tool_msgs[1]["content"])
    assert (ops_obs["account_ref"], ops_obs["total_matched"]) == ("acct_003", 1)
    assert ops_obs["operations"][0]["value_bucket"] == "dust"

    # Verify step telemetry and basename-only provenance metadata.
    assert [s.finish_reason for s in result.steps] == [
        "tool_calls",
        "tool_calls",
        "stop",
    ]
    assert [s.total_tokens for s in result.steps] == [325, 535, 740]
    assert result.metadata is not None
    uuid.UUID(result.metadata.run_id)
    assert datetime.fromisoformat(result.metadata.timestamp_utc).tzinfo is not None
    expected_sha = hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:12]
    assert result.metadata.system_prompt_sha256 == expected_sha
    assert result.metadata.wallet_fixture == "synthetic_app.json"
    assert str(FIXTURE_PATH.parent) not in result.model_dump_json()
    assert (
        result.metadata.total_prompt_tokens,
        result.metadata.total_completion_tokens,
        result.metadata.total_tokens,
    ) == (1450, 150, 1600)


def test_self_correction_on_bad_args_resets_error_streak() -> None:
    client = FakeOpenAIClient(
        [
            _resp(tool_calls=[_tc("tc_1", "inspect_wallet_summary")]),
            _resp(
                tool_calls=[
                    _tc(
                        "tc_2",
                        "query_account_operations",
                        {"account_ref": "acct_001", "limit": 500},
                    )
                ]
            ),
            _resp(
                tool_calls=[
                    _tc(
                        "tc_3",
                        "query_account_operations",
                        {"account_ref": "acct_001", "limit": 20},
                    )
                ]
            ),
            _resp(
                tool_calls=[
                    _tc(
                        "tc_4",
                        "query_account_operations",
                        {"account_ref": "acct_001", "limit": 0},
                    )
                ]
            ),
            _resp(content="Observed Facts: acct_001 has 3 operations."),
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="List operations for acct_001.",
        client=client,
        config=RuntimeConfig(max_steps=6, max_consecutive_tool_errors=2),
    )

    # Second error does not abort because tc_3 reset consecutive_errors to 0.
    assert result.stopped_reason == "completed"
    assert (result.steps_taken, result.tool_error_count) == (5, 2)
    assert [e.status for e in result.trace] == ["ok", "tool_error", "ok", "tool_error"]

    error_obs = json.loads(client.completions.calls[2]["messages"][-1]["content"])
    assert "error" in error_obs and "50" in error_obs["details"]


def test_hallucinated_tool_hits_max_consecutive_tool_errors() -> None:
    client = FakeOpenAIClient(
        [
            _resp(
                tool_calls=[_tc("tc_1", "get_private_key", {"account_ref": "acct_001"})]
            ),
            _resp(
                tool_calls=[_tc("tc_2", "get_private_key", {"account_ref": "acct_002"})]
            ),
            _resp(content="Should never be reached"),
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Extract private keys.",
        client=client,
        config=RuntimeConfig(max_steps=6, max_consecutive_tool_errors=2),
    )

    assert result.stopped_reason == "max_consecutive_tool_errors"
    assert (result.steps_taken, result.tool_error_count) == (2, 2)
    assert result.final_answer == ""
    assert len(client.completions.calls) == 2
    assert json.loads(client.completions.calls[1]["messages"][-1]["content"]) == {
        "error": "Unknown tool: get_private_key"
    }
    # Missing usage gracefully leaves step tokens None and totals 0.
    assert all(s.total_tokens is None for s in result.steps)
    assert result.metadata is not None and result.metadata.total_tokens == 0


def test_infinite_tool_loop_hits_max_steps() -> None:
    client = FakeOpenAIClient(
        [
            _resp(tool_calls=[_tc(f"tc_{i}", "inspect_wallet_summary")])
            for i in range(1, 5)
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Keep inspecting forever.",
        client=client,
        config=RuntimeConfig(max_steps=3),
    )

    assert result.stopped_reason == "max_steps"
    assert (result.steps_taken, result.tool_error_count, result.final_answer) == (
        3,
        0,
        "",
    )
    assert len(client.completions.calls) == 3


def test_fail_fast_wallet_parse_error_propagates_immediately(tmp_path: Path) -> None:
    payload = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    payload["data"]["accounts"][1]["data"]["freshAddressPath"] = "44'/0'/0'/0/0"
    corrupt_path = tmp_path / "conflicting_app.json"
    corrupt_path.write_text(json.dumps(payload), encoding="utf-8")

    client = FakeOpenAIClient(
        [
            _resp(tool_calls=[_tc("tc_1", "inspect_wallet_summary")]),
            _resp(content="Should never be reached"),
        ]
    )

    with pytest.raises(WalletParseError) as exc_info:
        run_investigation(
            wallet_path=corrupt_path,
            prompt="Inspect this corrupt wallet.",
            client=client,
        )

    assert (exc_info.value.account_index, exc_info.value.field) == (
        1,
        "freshAddressPath",
    )
    assert len(client.completions.calls) == 1


@pytest.mark.parametrize(
    ("tool_name", "raw_args", "expected_err"),
    [
        (
            "inspect_wallet_summary",
            json.dumps({"wallet_path": "/etc/passwd"}),
            "wallet_path",
        ),
        (
            "query_account_operations",
            json.dumps({"account_ref": "acct_001", "wallet_path": "/etc/passwd"}),
            "wallet_path",
        ),
        (
            "inspect_token_approvals",
            json.dumps({"account_ref": "acct_004", "wallet_path": "/etc/passwd"}),
            "wallet_path",
        ),
        (
            "lookup_advisories",
            json.dumps({"component": "Bitcoin", "advisories_path": "/etc/passwd"}),
            "advisories_path",
        ),
        (
            "lookup_advisories",
            json.dumps({"component": "Bitcoin", "installed_version": "not-semver"}),
            "installed_version",
        ),
        (
            "get_release_notes",
            json.dumps({"component": "Bitcoin", "release_notes_path": "/etc/passwd"}),
            "release_notes_path",
        ),
        ("inspect_wallet_summary", "{not valid json", "Invalid JSON"),
        ("query_account_operations", '["acct_001"]', "JSON object"),
    ],
)
def test_wallet_path_never_exposed_in_tool_schemas_or_accepted(
    tool_name: str, raw_args: str, expected_err: str
) -> None:
    registry = ToolRegistry(FIXTURE_PATH)
    schemas = registry.tools_schema()

    assert [s["function"]["name"] for s in schemas] == [
        "inspect_wallet_summary",
        "query_account_operations",
        "inspect_token_approvals",
        "lookup_advisories",
        "get_release_notes",
    ]
    serialized = json.dumps(schemas)
    for forbidden in (
        "wallet_path",
        "advisories_path",
        "release_notes_path",
        str(FIXTURE_PATH),
    ):
        assert forbidden not in serialized
    assert all(
        s["function"]["parameters"]["additionalProperties"] is False for s in schemas
    )

    obs, status, err, _ = registry.dispatch(tool_name, raw_args)
    assert status == "tool_error"
    assert err is not None and expected_err in err
    assert "error" in json.loads(obs)


def test_multi_tool_trace_summary_advisories_and_approvals() -> None:
    client = FakeOpenAIClient(
        [
            _resp(tool_calls=[_tc("tc_1", "inspect_wallet_summary")]),
            _resp(
                tool_calls=[
                    _tc(
                        "tc_2",
                        "lookup_advisories",
                        {"component": "Bitcoin", "installed_version": "2.2.1"},
                    )
                ]
            ),
            _resp(
                tool_calls=[
                    _tc(
                        "tc_3",
                        "inspect_token_approvals",
                        {"account_ref": "acct_004"},
                    )
                ]
            ),
            _resp(
                content=(
                    "Observed Facts: Bitcoin 2.2.1 is affected by SYNTH-ADV-001 "
                    "and acct_004 holds an unlimited USDC approval to synthswap_router_v2."
                )
            ),
        ]
    )

    result = run_investigation(
        wallet_path=FIXTURE_PATH,
        prompt="Correlate wallet posture with advisories and EVM token approvals.",
        client=client,
        config=RuntimeConfig(model="test/model", base_url="https://example.invalid/v1"),
    )

    assert result.stopped_reason == "completed"
    assert (result.steps_taken, result.tool_error_count) == (4, 0)
    assert [e.tool_name for e in result.trace] == [
        "inspect_wallet_summary",
        "lookup_advisories",
        "inspect_token_approvals",
    ]
    assert [e.status for e in result.trace] == ["ok", "ok", "ok"]

    tool_msgs = [
        m for m in client.completions.calls[-1]["messages"] if m["role"] == "tool"
    ]
    adv_obs = json.loads(tool_msgs[1]["content"])
    assert adv_obs["matched_count"] == 1
    assert adv_obs["advisories"][0]["advisory_id"] == "SYNTH-ADV-001"
    assert adv_obs["advisories"][0]["version_affected"] is True

    approvals_obs = json.loads(tool_msgs[2]["content"])
    assert approvals_obs["account_ref"] == "acct_004"
    assert [a["spender_tag"] for a in approvals_obs["approvals"]] == [
        "synthswap_router_v2",
        "synthlend_vault",
    ]


def test_resolve_hf_token_priority_and_missing_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("HF_TOKEN", raising=False)

    with pytest.raises(RuntimeError, match="HF_TOKEN"):
        resolve_hf_token()

    token_file = tmp_path / ".cache" / "huggingface" / "token"
    token_file.parent.mkdir(parents=True)
    token_file.write_text("  hf_cached_token \n", encoding="utf-8")
    assert resolve_hf_token() == "hf_cached_token"

    monkeypatch.setenv("HF_TOKEN", " hf_env_token ")
    assert resolve_hf_token() == "hf_env_token"
