"""Minimal, framework-free raw LLM tool-calling investigation loop."""

import hashlib
import os
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from openai import OpenAI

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
    "create_hf_client",
    "resolve_hf_token",
    "run_investigation",
]

SYSTEM_PROMPT = """\
You are Talos, a strictly read-only hardware-wallet security investigation agent.

Available read-only tools:
- `inspect_wallet_summary`: return the redacted wallet posture (desktop/device versions, installed apps, risky settings, and opaque `account_ref` summaries).
- `query_account_operations`: inspect bounded, redacted operations for a specific `account_ref`.
- `inspect_token_approvals`: inspect redacted EVM/ERC-20 token approvals for a specific `account_ref`.
- `lookup_advisories`: query threat-intelligence advisories by component, currency, failure class, spender tag, or installed version.
- `get_release_notes`: inspect component changelogs to detect silent security patches that may not mention a CVE.

Rules you must always follow:
1. Stay strictly read-only. Never attempt to access private keys, seeds, xpubs, raw addresses, or exact balances; only use the provided redacted inspection tools.
2. Always call `inspect_wallet_summary` first to inspect the wallet posture and discover valid `account_ref` handles before drilling down with `query_account_operations` or `inspect_token_approvals`.
3. Never compare version strings by hand when `lookup_advisories` can evaluate them: pass `installed_version` to `lookup_advisories` and rely on its deterministic `version_affected` boolean. When calling `get_release_notes`, pass `since_version` (the wallet's installed version) so you inspect all newer releases for silent security patches.
4. Whenever `inspect_token_approvals` returns any approval with a `spender_tag`, ALWAYS follow up with `lookup_advisories(spender_tag=...)` to verify whether that spender is known-compromised before producing your final answer.
5. Cite only facts directly observed in tool outputs. Never invent, extrapolate, or assume unobserved values.
6. Structure your final response into three clearly labeled sections:
   - Observed Facts: factual findings directly supported by tool outputs.
   - Inferences: security risk interpretations derived strictly from the observed facts.
   - Missing Information: data gaps, truncated query results, parse warnings, or external context not available in the tool outputs.
"""

_SYSTEM_PROMPT_SHA256 = hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:12]


def _extract_usage_tokens(response: Any) -> tuple[int | None, int | None, int | None]:
    """Safely extract prompt, completion, and total token counts from a response."""
    usage = getattr(response, "usage", None)
    if usage is None:
        return None, None, None
    if isinstance(usage, dict):
        return (
            usage.get("prompt_tokens"),
            usage.get("completion_tokens"),
            usage.get("total_tokens"),
        )
    return (
        getattr(usage, "prompt_tokens", None),
        getattr(usage, "completion_tokens", None),
        getattr(usage, "total_tokens", None),
    )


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
    advisories_path: str | Path | None = None,
    release_notes_path: str | Path | None = None,
) -> AgentRunResult:
    """Run a bounded, framework-free tool-calling investigation against a wallet export."""
    cfg = config if config is not None else RuntimeConfig()
    run_id = str(uuid.uuid4())
    timestamp_utc = datetime.now(UTC).isoformat()
    wallet_fixture = Path(wallet_path).name
    run_start = time.perf_counter()

    registry = ToolRegistry(
        wallet_path,
        advisories_path=advisories_path,
        release_notes_path=release_notes_path,
    )
    tools = registry.tools_schema()

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]
    trace: list[ToolCallTrace] = []
    steps: list[StepTrace] = []
    tool_error_count = 0
    consecutive_errors = 0
    total_prompt_tokens = 0
    total_completion_tokens = 0
    total_tokens = 0

    def _build_metadata() -> RunMetadata:
        return RunMetadata(
            run_id=run_id,
            timestamp_utc=timestamp_utc,
            model=cfg.model,
            base_url=cfg.base_url,
            system_prompt_sha256=_SYSTEM_PROMPT_SHA256,
            wallet_fixture=wallet_fixture,
            total_latency_ms=(time.perf_counter() - run_start) * 1000.0,
            total_prompt_tokens=total_prompt_tokens,
            total_completion_tokens=total_completion_tokens,
            total_tokens=total_tokens,
        )

    for step in range(1, cfg.max_steps + 1):
        llm_start = time.perf_counter()
        response = client.chat.completions.create(
            model=cfg.model,
            messages=messages,
            tools=tools,
            temperature=cfg.temperature,
        )
        llm_latency_ms = (time.perf_counter() - llm_start) * 1000.0

        choice = response.choices[0]
        finish_reason = getattr(choice, "finish_reason", None)
        prompt_tokens, completion_tokens, step_total_tokens = _extract_usage_tokens(
            response
        )
        if prompt_tokens is not None:
            total_prompt_tokens += prompt_tokens
        if completion_tokens is not None:
            total_completion_tokens += completion_tokens
        if step_total_tokens is not None:
            total_tokens += step_total_tokens
        elif prompt_tokens is not None or completion_tokens is not None:
            total_tokens += (prompt_tokens or 0) + (completion_tokens or 0)

        message = choice.message
        content = getattr(message, "content", None)
        tool_calls = getattr(message, "tool_calls", None) or []

        if not tool_calls:
            messages.append({"role": "assistant", "content": content or ""})
            steps.append(
                StepTrace(
                    step=step,
                    llm_latency_ms=llm_latency_ms,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=step_total_tokens,
                    finish_reason=finish_reason,
                    tool_calls=[],
                )
            )
            return AgentRunResult(
                final_answer=content or "",
                steps_taken=step,
                tool_error_count=tool_error_count,
                stopped_reason="completed",
                trace=trace,
                steps=steps,
                metadata=_build_metadata(),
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

        step_tool_calls: list[ToolCallTrace] = []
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
            call_trace = ToolCallTrace(
                step=step,
                tool_name=tc.function.name,
                arguments=parsed_args,
                status=status,
                error_message=error_message,
                latency_ms=latency_ms,
            )
            trace.append(call_trace)
            step_tool_calls.append(call_trace)

            if status == "ok":
                consecutive_errors = 0
            else:
                tool_error_count += 1
                consecutive_errors += 1

            if consecutive_errors >= cfg.max_consecutive_tool_errors:
                steps.append(
                    StepTrace(
                        step=step,
                        llm_latency_ms=llm_latency_ms,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        total_tokens=step_total_tokens,
                        finish_reason=finish_reason,
                        tool_calls=step_tool_calls,
                    )
                )
                return AgentRunResult(
                    final_answer="",
                    steps_taken=step,
                    tool_error_count=tool_error_count,
                    stopped_reason="max_consecutive_tool_errors",
                    trace=trace,
                    steps=steps,
                    metadata=_build_metadata(),
                )

        steps.append(
            StepTrace(
                step=step,
                llm_latency_ms=llm_latency_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=step_total_tokens,
                finish_reason=finish_reason,
                tool_calls=step_tool_calls,
            )
        )

    return AgentRunResult(
        final_answer="",
        steps_taken=cfg.max_steps,
        tool_error_count=tool_error_count,
        stopped_reason="max_steps",
        trace=trace,
        steps=steps,
        metadata=_build_metadata(),
    )
