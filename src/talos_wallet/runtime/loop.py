"""Minimal, framework-free raw LLM tool-calling investigation loop."""

import os
import time
from pathlib import Path
from typing import Any

from openai import OpenAI

from talos_wallet.runtime.registry import ToolRegistry
from talos_wallet.runtime.trace import AgentRunResult, RuntimeConfig, ToolCallTrace

__all__ = [
    "SYSTEM_PROMPT",
    "create_hf_client",
    "resolve_hf_token",
    "run_investigation",
]

SYSTEM_PROMPT = """\
You are Talos, a strictly read-only hardware-wallet security investigation agent.

Rules you must always follow:
1. Stay strictly read-only. Never attempt to access private keys, seeds, xpubs, raw addresses, or exact balances; only use the provided redacted inspection tools.
2. Always call `inspect_wallet_summary` first to inspect the wallet posture and discover valid `account_ref` handles before drilling down with `query_account_operations`.
3. Cite only facts directly observed in tool outputs. Never invent, extrapolate, or assume unobserved values.
4. Structure your final response into three clearly labeled sections:
   - Observed Facts: factual findings directly supported by tool outputs.
   - Inferences: security risk interpretations derived strictly from the observed facts.
   - Missing Information: data gaps, truncated query results, parse warnings, or external context (such as advisories or release notes) not available in the tool outputs.
"""


def resolve_hf_token() -> str:
    """Resolve a Hugging Face API token from HF_TOKEN or ~/.cache/huggingface/token.

    Never logs or prints the token.
    """
    env_token = os.environ.get("HF_TOKEN", "").strip()
    if env_token:
        return env_token

    token_file = Path.home() / ".cache" / "huggingface" / "token"
    if token_file.is_file():
        cached_token = token_file.read_text(encoding="utf-8").strip()
        if cached_token:
            return cached_token

    raise RuntimeError(
        "Hugging Face API token not found. Set the HF_TOKEN environment variable "
        "or log in so ~/.cache/huggingface/token contains a valid token."
    )


def create_hf_client(
    base_url: str = "https://router.huggingface.co/v1",
) -> OpenAI:
    """Create an OpenAI-compatible client authenticated with a Hugging Face token."""
    token = resolve_hf_token()
    return OpenAI(base_url=base_url, api_key=token)


def run_investigation(
    wallet_path: str | Path,
    prompt: str,
    client: Any,
    config: RuntimeConfig | None = None,
) -> AgentRunResult:
    """Run a bounded, framework-free tool-calling investigation against a wallet export."""
    cfg = config if config is not None else RuntimeConfig()
    registry = ToolRegistry(wallet_path)
    tools = registry.tools_schema()

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]
    trace: list[ToolCallTrace] = []
    tool_error_count = 0
    consecutive_errors = 0

    for step in range(1, cfg.max_steps + 1):
        response = client.chat.completions.create(
            model=cfg.model,
            messages=messages,
            tools=tools,
            temperature=cfg.temperature,
        )
        message = response.choices[0].message
        content = getattr(message, "content", None)
        tool_calls = getattr(message, "tool_calls", None) or []

        if not tool_calls:
            messages.append({"role": "assistant", "content": content or ""})
            return AgentRunResult(
                final_answer=content or "",
                steps_taken=step,
                tool_error_count=tool_error_count,
                stopped_reason="completed",
                trace=trace,
            )

        messages.append(
            {
                "role": "assistant",
                "content": content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ],
            }
        )

        for tc in tool_calls:
            start = time.perf_counter()
            observation, status, error_message, parsed_args = registry.dispatch(
                tc.function.name,
                tc.function.arguments,
            )
            latency_ms = (time.perf_counter() - start) * 1000.0

            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": observation,
                }
            )
            trace.append(
                ToolCallTrace(
                    step=step,
                    tool_name=tc.function.name,
                    arguments=parsed_args,
                    status=status,
                    error_message=error_message,
                    latency_ms=latency_ms,
                )
            )

            if status == "ok":
                consecutive_errors = 0
            else:
                tool_error_count += 1
                consecutive_errors += 1

            if consecutive_errors >= cfg.max_consecutive_tool_errors:
                return AgentRunResult(
                    final_answer="",
                    steps_taken=step,
                    tool_error_count=tool_error_count,
                    stopped_reason="max_consecutive_tool_errors",
                    trace=trace,
                )

    return AgentRunResult(
        final_answer="",
        steps_taken=cfg.max_steps,
        tool_error_count=tool_error_count,
        stopped_reason="max_steps",
        trace=trace,
    )
