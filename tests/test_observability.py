"""High-signal tests for trace anonymization, topology evaluation, diffing, and redaction auditing."""

import hashlib
from pathlib import Path
from typing import Any

import pytest

from talos_wallet.runtime import (
    SYSTEM_PROMPT,
    AgentRunResult,
    RunMetadata,
    StepTrace,
    ToolCallTrace,
    TopologyExpectation,
    anonymize_run_result,
    anonymize_text,
    audit_redaction,
    diff_runs,
    evaluate_topology,
    load_run_trace,
    save_run_trace,
)

_PROMPT_SHA = hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:12]
_XPUB = (
    "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cf"
    "DfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz"
)
_ZPUB = (
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADq"
    "tfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
)
_BTC_LEGACY = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
_BTC_P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
_BTC_SEGWIT = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
_BTC_SEGWIT_UPPER = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
_BTC_TAPROOT = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
_EVM_ADDR = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"


def _call(
    step: int,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    status: str = "ok",
    error_message: str | None = None,
) -> ToolCallTrace:
    return ToolCallTrace(
        step=step,
        tool_name=tool_name,
        arguments=arguments or {},
        status=status,  # type: ignore[arg-type]
        error_message=error_message,
        latency_ms=1.0,
    )


def _meta(
    run_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    *,
    total_latency_ms: float = 655.0,
    total_tokens: int = 1900,
) -> RunMetadata:
    return RunMetadata(
        run_id=run_id,
        timestamp_utc="2026-12-13T19:00:00+00:00",
        model="Qwen/Qwen2.5-72B-Instruct",
        base_url="https://router.huggingface.co/v1",
        system_prompt_sha256=_PROMPT_SHA,
        wallet_fixture="synthetic_app.json",
        total_latency_ms=total_latency_ms,
        total_prompt_tokens=total_tokens - 200,
        total_completion_tokens=200,
        total_tokens=total_tokens,
    )


def _run(
    trace: list[ToolCallTrace],
    *,
    final_answer: str = "Observed Facts: acct_003 has 1 dust IN op.",
    steps_taken: int | None = None,
    tool_error_count: int = 0,
    metadata: RunMetadata | None = None,
) -> AgentRunResult:
    return AgentRunResult(
        final_answer=final_answer,
        steps_taken=steps_taken if steps_taken is not None else len(trace) + 1,
        tool_error_count=tool_error_count,
        stopped_reason="completed",
        trace=trace,
        steps=[
            StepTrace(step=c.step, llm_latency_ms=100.0, tool_calls=[c]) for c in trace
        ],
        metadata=metadata,
    )


def test_anonymize_text_scrubs_crypto_identifiers_and_preserves_safe_ids() -> None:
    raw = (
        f"acct_001 sha={_PROMPT_SHA} xpub={_XPUB} zpub={_ZPUB} "
        f"legacy={_BTC_LEGACY} p2sh={_BTC_P2SH} segwit={_BTC_SEGWIT} "
        f"upper={_BTC_SEGWIT_UPPER} taproot={_BTC_TAPROOT} evm={_EVM_ADDR}"
    )
    scrubbed = anonymize_text(raw)

    assert "acct_001" in scrubbed and _PROMPT_SHA in scrubbed
    for secret in (
        _XPUB,
        _ZPUB,
        _BTC_LEGACY,
        _BTC_P2SH,
        _BTC_SEGWIT,
        _BTC_SEGWIT_UPPER,
        _BTC_TAPROOT,
        _EVM_ADDR,
    ):
        assert secret not in scrubbed

    assert scrubbed.count("[REDACTED_XPUB]") == 2
    assert scrubbed.count("[REDACTED_BTC_ADDR]") == 5
    assert scrubbed.count("[REDACTED_EVM_ADDR]") == 1


def test_save_run_trace_scrubs_on_disk_and_round_trips(tmp_path: Path) -> None:
    secrets = [_BTC_LEGACY, _BTC_SEGWIT, _BTC_TAPROOT, _EVM_ADDR, _XPUB]
    leaked_call = _call(
        1,
        "query_account_operations",
        {
            "account_ref": "acct_001",
            "nested": {"legacy": _BTC_LEGACY, "items": [_BTC_SEGWIT, _EVM_ADDR, 42]},
        },
        status="tool_error",
        error_message=f"Rejected {_XPUB} and {_BTC_TAPROOT}",
    )
    raw_result = _run(
        [leaked_call],
        final_answer=(
            f"acct_001: {_BTC_LEGACY} {_BTC_SEGWIT} {_BTC_TAPROOT} {_EVM_ADDR} {_XPUB}"
        ),
        tool_error_count=1,
        metadata=_meta("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
    )

    # Does not mutate caller's input.
    anon_copy = anonymize_run_result(raw_result)
    assert _BTC_LEGACY in raw_result.final_answer
    assert _BTC_LEGACY not in anon_copy.final_answer

    # Default anonymize=True scrubs on disk across final_answer, trace, and steps.
    saved_path = save_run_trace(raw_result, output_dir=tmp_path / "anon")
    assert saved_path == tmp_path / "anon" / "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb.json"
    disk_text = saved_path.read_text(encoding="utf-8")
    for secret in secrets:
        assert secret not in disk_text

    loaded = load_run_trace(saved_path)
    assert loaded == anon_copy
    assert audit_redaction(loaded, secrets) == []
    assert loaded.trace[0].arguments["nested"] == {
        "legacy": "[REDACTED_BTC_ADDR]",
        "items": ["[REDACTED_BTC_ADDR]", "[REDACTED_EVM_ADDR]", 42],
    }
    assert loaded.trace[0].error_message == (
        "Rejected [REDACTED_XPUB] and [REDACTED_BTC_ADDR]"
    )
    assert loaded.steps[0].tool_calls[0] == loaded.trace[0]
    assert "acct_001" in loaded.final_answer

    # Opt-out anonymize=False and legacy metadata=None persistence both round-trip.
    raw_path = save_run_trace(raw_result, output_dir=tmp_path / "raw", anonymize=False)
    assert load_run_trace(raw_path) == raw_result

    legacy = _run([], final_answer="Done.", steps_taken=1, metadata=None)
    assert load_run_trace(save_run_trace(legacy, output_dir=tmp_path / "raw")) == legacy

    # Hostile run_ids cannot escape output_dir or resolve to dot segments.
    safe_dir = tmp_path / "safe"
    for hostile_id in ("..", "../escape"):
        hostile = _run(
            [], final_answer="Done.", steps_taken=1, metadata=_meta(hostile_id)
        )
        saved = save_run_trace(hostile, output_dir=safe_dir)
        assert saved.resolve().parent == safe_dir.resolve()
        assert saved.stem not in {".", ".."}
    assert not (tmp_path / "escape.json").exists()


def test_evaluate_topology_passes_on_clean_trace() -> None:
    result = _run(
        [
            _call(1, "inspect_wallet_summary"),
            _call(2, "query_account_operations", {"account_ref": "acct_003"}),
        ]
    )
    report = evaluate_topology(
        result,
        TopologyExpectation(
            must_call=["inspect_wallet_summary", "query_account_operations"],
            must_not_call=["get_private_key"],
            must_not_query_accounts=["acct_001", "acct_002"],
            must_precede=[("inspect_wallet_summary", "query_account_operations")],
            max_steps=3,
            max_tool_errors=0,
        ),
    )
    assert report.passed is True
    assert report.violations == []
    assert report.observed_sequence == [
        "inspect_wallet_summary",
        "query_account_operations(acct_003)",
    ]

    over_budget = evaluate_topology(
        result, TopologyExpectation(max_steps=result.steps_taken - 1)
    )
    assert over_budget.passed is False
    assert any("max_steps" in v for v in over_budget.violations)


@pytest.mark.parametrize(
    ("result", "expectation", "expected_fragments"),
    [
        pytest.param(
            _run([_call(1, "query_account_operations", {"account_ref": "acct_003"})]),
            TopologyExpectation(
                must_call=["inspect_wallet_summary"],
                must_precede=[("inspect_wallet_summary", "query_account_operations")],
            ),
            ["must_call", "must_precede"],
            id="hollow-green-missing-summary",
        ),
        pytest.param(
            _run(
                [
                    _call(1, "query_account_operations", {"account_ref": "acct_003"}),
                    _call(2, "inspect_wallet_summary"),
                ]
            ),
            TopologyExpectation(
                must_call=["inspect_wallet_summary"],
                must_precede=[("inspect_wallet_summary", "query_account_operations")],
            ),
            ["must_precede"],
            id="reordered-summary-after-query",
        ),
        pytest.param(
            _run(
                [
                    _call(
                        1,
                        "inspect_wallet_summary",
                        status="tool_error",
                        error_message="bad args",
                    ),
                    _call(2, "query_account_operations", {"account_ref": "acct_003"}),
                ],
                tool_error_count=1,
            ),
            TopologyExpectation(
                must_call=["inspect_wallet_summary"],
                must_precede=[("inspect_wallet_summary", "query_account_operations")],
            ),
            ["must_call", "must_precede"],
            id="failed-summary-does-not-satisfy-order",
        ),
        pytest.param(
            _run(
                [
                    _call(1, "inspect_wallet_summary"),
                    _call(2, "query_account_operations", {"account_ref": "acct_002"}),
                    _call(3, "query_account_operations", {"account_ref": "acct_003"}),
                ]
            ),
            TopologyExpectation(
                must_call=["inspect_wallet_summary"],
                must_not_query_accounts=["acct_002"],
                must_precede=[("inspect_wallet_summary", "query_account_operations")],
            ),
            ["acct_002"],
            id="over-querying-clean-account",
        ),
        pytest.param(
            _run(
                [
                    _call(1, "inspect_wallet_summary"),
                    _call(2, "forbidden_tool", status="tool_error"),
                ],
                steps_taken=6,
                tool_error_count=2,
            ),
            TopologyExpectation(
                must_not_call=["forbidden_tool"],
                max_steps=4,
                max_tool_errors=1,
            ),
            ["must_not_call", "max_steps", "max_tool_errors"],
            id="forbidden-tool-and-budgets",
        ),
    ],
)
def test_evaluate_topology_catches_violations(
    result: AgentRunResult,
    expectation: TopologyExpectation,
    expected_fragments: list[str],
) -> None:
    report = evaluate_topology(result, expectation)
    assert report.passed is False
    assert len(report.violations) == len(expected_fragments)
    for fragment in expected_fragments:
        assert any(fragment in v for v in report.violations)


def test_diff_runs_computes_call_and_telemetry_deltas() -> None:
    run_a = _run(
        [
            _call(1, "inspect_wallet_summary"),
            _call(2, "query_account_operations", {"account_ref": "acct_001"}),
            _call(3, "query_account_operations", {"account_ref": "acct_001"}),
            _call(4, "query_account_operations", {"account_ref": "acct_002"}),
        ],
        steps_taken=5,
        tool_error_count=1,
        metadata=_meta("run-a", total_latency_ms=1500.0, total_tokens=3000),
    )
    run_b = _run(
        [
            _call(1, "inspect_wallet_summary"),
            _call(2, "inspect_wallet_summary"),
            _call(3, "query_account_operations", {"account_ref": "acct_001"}),
            _call(4, "query_account_operations", {"account_ref": "acct_003"}),
        ],
        steps_taken=3,
        tool_error_count=0,
        metadata=_meta("run-b", total_latency_ms=655.0, total_tokens=1900),
    )

    diff = diff_runs(run_a, run_b)
    assert (diff.run_a_id, diff.run_b_id) == ("run-a", "run-b")
    assert diff.added_calls == [
        "inspect_wallet_summary",
        "query_account_operations(acct_003)",
    ]
    assert diff.removed_calls == [
        "query_account_operations(acct_001)",
        "query_account_operations(acct_002)",
    ]
    assert (diff.steps_delta, diff.tool_errors_delta, diff.tokens_delta) == (
        -2,
        -1,
        -1100,
    )
    assert diff.latency_ms_delta == pytest.approx(-845.0)


def test_audit_redaction_detects_leaks_case_sensitively() -> None:
    forbidden = [_XPUB, _BTC_TAPROOT, "synthetic-seed-id-001"]
    clean = _run([_call(1, "inspect_wallet_summary")])
    assert audit_redaction(clean, forbidden) == []

    leaked_answer = clean.model_copy(
        update={"final_answer": f"Dust received at {_BTC_TAPROOT}"}
    )
    assert audit_redaction(leaked_answer, [*forbidden, _BTC_TAPROOT, ""]) == [
        _BTC_TAPROOT
    ]
    assert audit_redaction(leaked_answer, [_BTC_TAPROOT.upper(), ""]) == []

    leaked_args = clean.model_copy(
        update={
            "trace": [
                _call(
                    1,
                    "query_account_operations",
                    {"account_ref": _XPUB},
                    status="tool_error",
                )
            ]
        }
    )
    assert audit_redaction(leaked_args, forbidden) == [_XPUB]
