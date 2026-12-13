"""Minimal CLI probe for running a read-only Talos wallet investigation."""

import argparse
import json
from collections.abc import Sequence

from talos_wallet.runtime import (
    AgentRunResult,
    RuntimeConfig,
    create_hf_client,
    run_investigation,
    save_run_trace,
)

__all__ = [
    "build_parser",
    "format_run_result",
    "main",
]


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    defaults = RuntimeConfig()
    parser = argparse.ArgumentParser(
        prog="python -m talos_wallet.cli",
        description="Run a read-only Talos wallet security investigation.",
    )
    parser.add_argument(
        "--wallet",
        required=True,
        help="Path to the wallet app.json export.",
    )
    parser.add_argument(
        "--prompt",
        required=True,
        help="Investigation prompt for Talos.",
    )
    parser.add_argument(
        "--model",
        default=defaults.model,
        help=f"Model identifier (default: {defaults.model}).",
    )
    parser.add_argument(
        "--base-url",
        default=defaults.base_url,
        help=f"OpenAI-compatible API base URL (default: {defaults.base_url}).",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=defaults.max_steps,
        help=f"Maximum LLM reasoning steps (default: {defaults.max_steps}).",
    )
    parser.add_argument(
        "--advisories",
        default=None,
        help="Optional path to synthetic threat-intelligence advisories JSON file.",
    )
    parser.add_argument(
        "--release-notes",
        default=None,
        help="Optional path to synthetic component release notes JSON file.",
    )
    parser.add_argument(
        "--save-trace-dir",
        default=None,
        help="Optional directory to save the AgentRunResult JSON trace artifact.",
    )
    return parser


def _single_line(text: str, max_len: int = 120) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_len:
        return collapsed
    return f"{collapsed[: max_len - 3]}..."


def format_run_result(result: AgentRunResult) -> str:
    """Format an AgentRunResult with a readable trace table and final answer."""
    lines: list[str] = ["=== Execution Trace ==="]
    if not result.trace:
        lines.append("(no tool calls)")
    else:
        headers = ("step", "tool", "args", "status", "latency_ms", "error")
        rows: list[tuple[str, str, str, str, str, str]] = []
        for entry in result.trace:
            args_str = json.dumps(
                entry.arguments, sort_keys=True, separators=(",", ":")
            )
            err_str = _single_line(entry.error_message) if entry.error_message else "-"
            rows.append(
                (
                    str(entry.step),
                    entry.tool_name,
                    args_str,
                    entry.status,
                    f"{entry.latency_ms:.2f}",
                    err_str,
                )
            )

        widths = [
            max(len(headers[i]), *(len(row[i]) for row in rows))
            for i in range(len(headers))
        ]
        header_line = " | ".join(
            headers[i].ljust(widths[i]) for i in range(len(headers))
        )
        sep_line = "-+-".join("-" * widths[i] for i in range(len(headers)))
        lines.append(header_line)
        lines.append(sep_line)
        for row in rows:
            lines.append(
                " | ".join(row[i].ljust(widths[i]) for i in range(len(headers)))
            )

    lines.append("")
    lines.append(
        f"stopped_reason: {result.stopped_reason} | "
        f"steps_taken: {result.steps_taken} | "
        f"tool_error_count: {result.tool_error_count}"
    )
    lines.append("")
    lines.append("=== Final Answer ===")
    lines.append(result.final_answer or "(no final answer)")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    config = RuntimeConfig(
        base_url=args.base_url,
        model=args.model,
        max_steps=args.max_steps,
    )
    client = create_hf_client(base_url=config.base_url)
    result = run_investigation(
        wallet_path=args.wallet,
        prompt=args.prompt,
        client=client,
        config=config,
        advisories_path=args.advisories,
        release_notes_path=args.release_notes,
    )
    print(format_run_result(result))
    if args.save_trace_dir:
        saved_path = save_run_trace(result, args.save_trace_dir)
        meta = result.metadata
        if meta is not None:
            print(
                f"\nTrace saved to: {saved_path} | "
                f"tokens: {meta.total_tokens} "
                f"(prompt={meta.total_prompt_tokens}, "
                f"completion={meta.total_completion_tokens}) | "
                f"total_latency_ms: {meta.total_latency_ms:.2f}"
            )
        else:
            print(f"\nTrace saved to: {saved_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
