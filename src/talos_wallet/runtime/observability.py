"""Trace persistence, behavioral topology checking, run diffing, and redaction auditing."""

import re
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from talos_wallet.runtime.trace import AgentRunResult, StepTrace, ToolCallTrace

__all__ = [
    "RunDiff",
    "TopologyExpectation",
    "TopologyReport",
    "anonymize_run_result",
    "anonymize_text",
    "audit_redaction",
    "diff_runs",
    "evaluate_topology",
    "load_run_trace",
    "save_run_trace",
]

_XPUB_RE = re.compile(r"\b(?:xpub|ypub|zpub|tpub|upub|vpub)[1-9A-HJ-NP-Za-km-z]{20,}\b")
_BTC_BECH32_RE = re.compile(
    r"\b(?:bc1|tb1)[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}\b",
    re.IGNORECASE,
)
_BTC_BASE58_RE = re.compile(r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b")
_EVM_ADDR_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")


def anonymize_text(text: str) -> str:
    """Scrub crypto keys and addresses from free-form text deterministically."""
    scrubbed = _XPUB_RE.sub("[REDACTED_XPUB]", text)
    scrubbed = _BTC_BECH32_RE.sub("[REDACTED_BTC_ADDR]", scrubbed)
    scrubbed = _BTC_BASE58_RE.sub("[REDACTED_BTC_ADDR]", scrubbed)
    scrubbed = _EVM_ADDR_RE.sub("[REDACTED_EVM_ADDR]", scrubbed)
    return scrubbed


def _anonymize_value(value: Any) -> Any:
    if isinstance(value, str):
        return anonymize_text(value)
    if isinstance(value, list):
        return [_anonymize_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_anonymize_value(item) for item in value)
    if isinstance(value, dict):
        return {key: _anonymize_value(item) for key, item in value.items()}
    return value


def _anonymize_tool_call(entry: ToolCallTrace) -> ToolCallTrace:
    return entry.model_copy(
        update={
            "arguments": _anonymize_value(entry.arguments),
            "error_message": (
                anonymize_text(entry.error_message)
                if entry.error_message is not None
                else None
            ),
        }
    )


def _anonymize_step(step: StepTrace) -> StepTrace:
    return step.model_copy(
        update={
            "tool_calls": [_anonymize_tool_call(tc) for tc in step.tool_calls],
        }
    )


def anonymize_run_result(result: AgentRunResult) -> AgentRunResult:
    """Return a new anonymized copy of an AgentRunResult for safe persistence."""
    return result.model_copy(
        update={
            "final_answer": anonymize_text(result.final_answer),
            "trace": [_anonymize_tool_call(tc) for tc in result.trace],
            "steps": [_anonymize_step(step) for step in result.steps],
            "metadata": (
                result.metadata.model_copy() if result.metadata is not None else None
            ),
        }
    )


def _format_trace_call(entry: ToolCallTrace) -> str:
    """Format a tool call trace entry into a canonical behavioral sequence label."""
    account_ref = entry.arguments.get("account_ref")
    if isinstance(account_ref, str) and account_ref:
        return f"{entry.tool_name}({account_ref})"
    return entry.tool_name


def save_run_trace(
    result: AgentRunResult,
    output_dir: str | Path = "traces",
    *,
    anonymize: bool = True,
) -> Path:
    """Persist an AgentRunResult as formatted JSON at <output_dir>/<run_id>.json."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = anonymize_run_result(result) if anonymize else result

    raw_run_id = (
        payload.metadata.run_id
        if payload.metadata is not None and payload.metadata.run_id
        else str(uuid.uuid4())
    )
    safe_run_id = Path(raw_run_id).name
    if not safe_run_id or safe_run_id in {".", ".."}:
        safe_run_id = str(uuid.uuid4())

    output_path = out_dir / f"{safe_run_id}.json"
    output_path.write_text(payload.model_dump_json(indent=2), encoding="utf-8")
    return output_path


def load_run_trace(path: str | Path) -> AgentRunResult:
    """Load and validate an AgentRunResult from a saved JSON trace file."""
    content = Path(path).read_text(encoding="utf-8")
    return AgentRunResult.model_validate_json(content)


class TopologyExpectation(BaseModel):
    """PathForge-style behavioral topology invariants for an investigation trace."""

    model_config = ConfigDict(extra="forbid")

    must_call: list[str] = Field(default_factory=list)
    must_not_call: list[str] = Field(default_factory=list)
    must_not_query_accounts: list[str] = Field(default_factory=list)
    must_precede: list[tuple[str, str]] = Field(default_factory=list)
    max_steps: int | None = Field(default=None, ge=0)
    max_tool_errors: int | None = Field(default=None, ge=0)


class TopologyReport(BaseModel):
    """Evaluation report of a run trace against a TopologyExpectation."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    observed_sequence: list[str]
    violations: list[str] = Field(default_factory=list)


def evaluate_topology(
    result: AgentRunResult,
    expectation: TopologyExpectation,
) -> TopologyReport:
    """Evaluate an AgentRunResult's tool-call topology against behavioral expectations."""
    observed_sequence = [_format_trace_call(entry) for entry in result.trace]
    violations: list[str] = []

    for tool_name in expectation.must_call:
        if not any(
            entry.tool_name == tool_name and entry.status == "ok"
            for entry in result.trace
        ):
            violations.append(
                f"must_call violated: '{tool_name}' was never called with status='ok'"
            )

    for tool_name in expectation.must_not_call:
        if any(entry.tool_name == tool_name for entry in result.trace):
            violations.append(
                f"must_not_call violated: forbidden tool '{tool_name}' was called"
            )

    for acct_ref in expectation.must_not_query_accounts:
        if any(
            entry.tool_name == "query_account_operations"
            and entry.arguments.get("account_ref") == acct_ref
            for entry in result.trace
        ):
            violations.append(
                "must_not_query_accounts violated: "
                f"account '{acct_ref}' was queried via query_account_operations"
            )

    for tool_a, tool_b in expectation.must_precede:
        first_b = next(
            (
                idx
                for idx, entry in enumerate(result.trace)
                if entry.tool_name == tool_b
            ),
            None,
        )
        if first_b is None:
            continue
        first_a_ok = next(
            (
                idx
                for idx, entry in enumerate(result.trace)
                if entry.tool_name == tool_a and entry.status == "ok"
            ),
            None,
        )
        if first_a_ok is None:
            violations.append(
                f"must_precede violated: '{tool_b}' was called without a prior "
                f"status='ok' call to '{tool_a}'"
            )
        elif first_a_ok >= first_b:
            violations.append(
                f"must_precede violated: first status='ok' call to '{tool_a}' "
                f"(index {first_a_ok}) did not precede first call to '{tool_b}' "
                f"(index {first_b})"
            )

    if expectation.max_steps is not None and result.steps_taken > expectation.max_steps:
        violations.append(
            f"max_steps violated: steps_taken={result.steps_taken} "
            f"exceeds max_steps={expectation.max_steps}"
        )

    if (
        expectation.max_tool_errors is not None
        and result.tool_error_count > expectation.max_tool_errors
    ):
        violations.append(
            f"max_tool_errors violated: tool_error_count={result.tool_error_count} "
            f"exceeds max_tool_errors={expectation.max_tool_errors}"
        )

    return TopologyReport(
        passed=len(violations) == 0,
        observed_sequence=observed_sequence,
        violations=violations,
    )


class RunDiff(BaseModel):
    """Semantic diff comparing tool sequences and telemetry between two runs."""

    model_config = ConfigDict(extra="forbid")

    run_a_id: str | None
    run_b_id: str | None
    sequence_a: list[str]
    sequence_b: list[str]
    added_calls: list[str]
    removed_calls: list[str]
    steps_delta: int
    tool_errors_delta: int
    tokens_delta: int
    latency_ms_delta: float


def diff_runs(run_a: AgentRunResult, run_b: AgentRunResult) -> RunDiff:
    """Compare two AgentRunResults (run_b relative to run_a)."""
    sequence_a = [_format_trace_call(entry) for entry in run_a.trace]
    sequence_b = [_format_trace_call(entry) for entry in run_b.trace]

    remaining_b = Counter(sequence_b)
    removed_calls: list[str] = []
    for call in sequence_a:
        if remaining_b[call] > 0:
            remaining_b[call] -= 1
        else:
            removed_calls.append(call)

    remaining_a = Counter(sequence_a)
    added_calls: list[str] = []
    for call in sequence_b:
        if remaining_a[call] > 0:
            remaining_a[call] -= 1
        else:
            added_calls.append(call)

    tokens_a = run_a.metadata.total_tokens if run_a.metadata is not None else 0
    tokens_b = run_b.metadata.total_tokens if run_b.metadata is not None else 0
    latency_a = run_a.metadata.total_latency_ms if run_a.metadata is not None else 0.0
    latency_b = run_b.metadata.total_latency_ms if run_b.metadata is not None else 0.0

    return RunDiff(
        run_a_id=run_a.metadata.run_id if run_a.metadata is not None else None,
        run_b_id=run_b.metadata.run_id if run_b.metadata is not None else None,
        sequence_a=sequence_a,
        sequence_b=sequence_b,
        added_calls=added_calls,
        removed_calls=removed_calls,
        steps_delta=run_b.steps_taken - run_a.steps_taken,
        tool_errors_delta=run_b.tool_error_count - run_a.tool_error_count,
        tokens_delta=tokens_b - tokens_a,
        latency_ms_delta=latency_b - latency_a,
    )


def audit_redaction(
    result: AgentRunResult,
    forbidden_literals: list[str],
) -> list[str]:
    """Scan serialized AgentRunResult case-sensitively for leaked sensitive literals."""
    serialized = result.model_dump_json()
    leaked: list[str] = []
    seen: set[str] = set()
    for literal in forbidden_literals:
        if not literal or literal in seen:
            continue
        if literal in serialized:
            leaked.append(literal)
            seen.add(literal)
    return leaked
