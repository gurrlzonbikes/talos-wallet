"""Strict Pydantic v2 runtime configuration and execution trace contracts."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "AgentRunResult",
    "RuntimeConfig",
    "ToolCallTrace",
]


class ToolCallTrace(BaseModel):
    """Structured record of a single LLM tool invocation."""

    model_config = ConfigDict(extra="forbid")

    step: int = Field(ge=1)
    tool_name: str
    arguments: dict[str, Any]
    status: Literal["ok", "tool_error"]
    error_message: str | None = None
    latency_ms: float = Field(ge=0.0)


class AgentRunResult(BaseModel):
    """Terminal result and full tool trace of an investigation run."""

    model_config = ConfigDict(extra="forbid")

    final_answer: str
    steps_taken: int = Field(ge=0)
    tool_error_count: int = Field(ge=0)
    stopped_reason: Literal[
        "completed",
        "max_steps",
        "max_consecutive_tool_errors",
    ]
    trace: list[ToolCallTrace] = Field(default_factory=list)


class RuntimeConfig(BaseModel):
    """Execution parameters for the raw LLM tool-calling loop."""

    model_config = ConfigDict(extra="forbid")

    base_url: str = "https://router.huggingface.co/v1"
    model: str = "Qwen/Qwen2.5-72B-Instruct"
    max_steps: int = Field(default=6, ge=1, le=20)
    max_consecutive_tool_errors: int = Field(default=2, ge=1, le=5)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
