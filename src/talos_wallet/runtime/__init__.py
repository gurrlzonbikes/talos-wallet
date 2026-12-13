"""Minimal, framework-free LLM tool-calling runtime for talos-wallet."""

from talos_wallet.runtime.loop import (
    SYSTEM_PROMPT,
    create_hf_client,
    resolve_hf_token,
    run_investigation,
)
from talos_wallet.runtime.observability import (
    RunDiff,
    TopologyExpectation,
    TopologyReport,
    anonymize_run_result,
    anonymize_text,
    audit_redaction,
    diff_runs,
    evaluate_topology,
    load_run_trace,
    save_run_trace,
)
from talos_wallet.runtime.registry import ToolRegistry
from talos_wallet.runtime.trace import (
    AgentRunResult,
    RunMetadata,
    RuntimeConfig,
    StepTrace,
    ToolCallTrace,
)

__all__ = [
    "SYSTEM_PROMPT",
    "AgentRunResult",
    "RunDiff",
    "RunMetadata",
    "RuntimeConfig",
    "StepTrace",
    "ToolCallTrace",
    "ToolRegistry",
    "TopologyExpectation",
    "TopologyReport",
    "anonymize_run_result",
    "anonymize_text",
    "audit_redaction",
    "create_hf_client",
    "diff_runs",
    "evaluate_topology",
    "load_run_trace",
    "resolve_hf_token",
    "run_investigation",
    "save_run_trace",
]
