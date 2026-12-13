"""Minimal, framework-free LLM tool-calling runtime for talos-wallet."""

from talos_wallet.runtime.loop import (
    SYSTEM_PROMPT,
    create_hf_client,
    resolve_hf_token,
    run_investigation,
)
from talos_wallet.runtime.registry import ToolRegistry
from talos_wallet.runtime.trace import AgentRunResult, RuntimeConfig, ToolCallTrace

__all__ = [
    "SYSTEM_PROMPT",
    "AgentRunResult",
    "RuntimeConfig",
    "ToolCallTrace",
    "ToolRegistry",
    "create_hf_client",
    "resolve_hf_token",
    "run_investigation",
]
