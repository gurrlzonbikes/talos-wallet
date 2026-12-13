<p align="center">
  <img src="assets/talos-icon.jpg" alt="Talos Wallet Sentinel Mascot" width="140" />
</p>

# talos-wallet

> **🚧 Work in Progress — Milestone 3 Complete**
>
> Deterministic wallet data contracts, fail-fast parser, strict redaction boundary, read-only inspection & EVM token-approval tools, synthetic multi-class threat advisories & release-note silent-patch lookup, framework-free LLM tool-calling loop, observability (scrub-on-write trace anonymization, PathForge topology checker, run diffing, redaction auditing), and a mutation-verified test suite are implemented and tested. Stateful multi-step investigation and evaluation benchmarks are next.

![Status: WIP](https://img.shields.io/badge/status-work%20in%20progress-amber)
![Milestone: 3 Complete](https://img.shields.io/badge/milestone-3%20complete-brightgreen)
![Python: 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Mode: Strictly Read-Only](https://img.shields.io/badge/mode-strictly%20read--only-informational)

**Named after Talos**, the bronze automaton of Greek mythology who patrolled the shores of Crete to spot threats before they landed, **`talos-wallet`** is an autonomous, strictly read-only hardware-wallet security investigation agent built on synthetic data as an AI engineering showcase.

Most wallet security risks don't arrive with a red banner. They hide in unremarkable firmware changelogs, out-of-band vulnerability disclosures, or quiet structural drift inside a local wallet export. `talos-wallet` demonstrates how to pair a deterministic, redaction-enforced Python core with an agentic investigation loop so an LLM can reason about wallet posture *without ever seeing a private key, extended public key, raw address, or exact balance*.

---

## Safety & Scope

This repository is an **AI engineering and security-architecture showcase**, not a production wallet utility:

- **100% Read-Only:** Never mutates wallet files, never broadcasts transactions, and never touches network signing paths.
- **100% Synthetic Fixtures:** All test data (including [`fixtures/synthetic_app.json`](fixtures/synthetic_app.json)) is completely fabricated. No real wallets, addresses, or transaction histories exist anywhere in this repo.
- **Zero Private Keys or Signing:** No seed phrases, key material, hardware-device transport, or signing capabilities exist or will be added.
- **Not a Vendor Integration or Commercial Product:** The fixture schema is modeled after Ledger-Live-shaped `app.json` exports purely as a realistic structural target; this project is independent and unaffiliated with Ledger or any wallet vendor.

---

## The Three Investigation Triggers

`talos-wallet` is designed around three real-world triggers that warrant an automated posture check:

1. **App & Firmware Release Notes / Changelogs**
   Parsing unstructured release notes and diffing them against a wallet's reported desktop, firmware, and coin-app versions to surface *silent security patches* (e.g., signing parser fixes, derivation edge cases, or deprecated script paths) that don't always carry a CVE.
2. **External Threat Intelligence Signals**
   Correlating out-of-band disclosures, security advisories, and protocol bugs against installed apps, script types, and historical activity—flagging exposure *before* official vendor alerts propagate.
3. **Proactive Structural Audits of `app.json` Exports**
   Inspecting wallet posture directly for structural risk signals: legacy vs. SegWit/Taproot script distribution, receive-address reuse, dust/operation bloat, unexpected extra operation metadata (e.g., inscription/memo keys), and risky desktop or device flags (`allowDebugApps`, `allowExperimentalApps`, `developerMode`, dev firmware).

---

## Architecture & Key Engineering Principles

`talos-wallet` follows a **Hexagonal (Ports & Adapters)** layout. The entire deterministic core—data contracts, parser protocol, stdlib JSON parser, and inspection tools—has **zero LLM or agent-framework dependencies**. Thin model runtimes and framework adapters will wrap this core in Milestones 2+.

```text
                        ┌────────────────────────────────────┐
                        │   Agent Runtime / Adapters (M2+)   │
                        │  (raw tool loop, LangGraph, etc.)  │
                        └─────────────────┬──────────────────┘
                                          │  JSON-serializable Pydantic models only
                                          │  (never raw app.json or secrets)
                   ┌──────────────────────▼──────────────────────┐
                   │         Tool Boundary  (tools/)             │
                   │  • inspect_wallet_summary()   [overview]    │
                   │  • query_account_operations() [drill-down]  │
                   └──────────────────────┬──────────────────────┘
                                          │  enforces strict contracts
                                          │  (models.py, extra="forbid")
                   ┌──────────────────────▼──────────────────────┐
                   │        Parser Port  (parsers/base.py)       │
                   │           WalletParser Protocol             │
                   └──────────────────────┬──────────────────────┘
                                          │  fail-fast validation
                                          │  (raises WalletParseError)
                   ┌──────────────────────▼──────────────────────┐
                   │     StdlibJsonWalletParser (json_parser)    │
                   └──────────────────────┬──────────────────────┘
                                          │  read-only file access
                                          ▼
                                 app.json (synthetic)
```

### Core Engineering Principles

- **Hexagonal / Ports & Adapters Layout**
  Domain contracts (`src/talos_wallet/models.py`), parser interfaces and implementations (`src/talos_wallet/parsers/`), and pure tool functions (`src/talos_wallet/tools/`) are completely decoupled from any LLM SDK. Swapping parsers or comparing agent frameworks later requires zero changes to the security core.
- **Progressive Disclosure**
  Instead of dumping an entire `app.json` into context, the agent starts with a compact, cheap overview via `inspect_wallet_summary()` (`WalletPosture`) and drills down on a specific account only when warranted via bounded `query_account_operations()` calls (`OperationFilter` capped at `limit <= 50` with explicit `total_matched` and `truncated` metadata).
- **Strict Redaction at the Tool Boundary**
  Every Pydantic v2 contract enforces `ConfigDict(extra="forbid")`. Sensitive fields—`xpub`, `seedIdentifier`, raw `freshAddress`, `senders`/`recipients`, exact `balance` and operation `value` amounts, transaction `hash`/`id`, and raw `extra` values—are stripped or bucketed (`ValueBucket`: `dust`, `small`, `medium`, `large`) before crossing the tool boundary. Accounts are referenced only by opaque positional handles (`acct_001`, `acct_002`, ...), and derivation paths are truncated to hardened prefixes (e.g., `84'/0'/0'`).
- **Fail-Fast Security Boundary**
  A security tool that silently skips broken accounts creates dangerous blind spots. `StdlibJsonWalletParser` raises `WalletParseError` (annotated with `account_index` and `field`) on corrupt JSON, missing structural fields, malformed operations, unknown `account_ref` queries, or conflicting Bitcoin account invariants (e.g., `derivationMode: "native_segwit"` paired with a `44'` path or `bc1p` address). Non-critical metadata gaps (like a missing `lastSeenDevice`) degrade safely with explicit `parse_warnings`.

### Repository Layout

```text
talos-wallet/
├── fixtures/
│   ├── synthetic_app.json            # 100% synthetic Ledger-Live-shaped fixture
│   ├── synthetic_advisories.json     # Synthetic multi-class threat advisories
│   └── synthetic_release_notes.json  # Synthetic component changelogs (silent patches)
├── src/talos_wallet/
│   ├── models.py                     # Strict Pydantic v2 contracts (extra="forbid")
│   ├── parsers/
│   │   ├── base.py                   # WalletParser protocol & WalletParseError
│   │   └── json_parser.py            # Fail-fast stdlib JSON parser & redactor
│   ├── tools/
│   │   ├── wallet.py                 # Framework-free inspection, ops, & approval tools
│   │   └── advisories.py             # Advisory semver matching & release-note lookup
│   ├── runtime/
│   │   ├── trace.py                  # Execution trace & runtime config contracts
│   │   ├── registry.py               # Allowlisted tool schemas & split error policy
│   │   ├── loop.py                   # Minimal raw OpenAI-compatible tool-calling loop
│   │   └── observability.py          # Scrub-on-write traces, topology checker, & diffs
│   └── cli.py                        # Live investigation probe CLI
└── tests/
    ├── test_models.py                # Contract, bounds, & extra-field rejection tests
    ├── test_wallet_tools.py          # Redaction, progressive query, & fail-fast tests
    ├── test_advisories.py            # Semver advisory, alias, release-note, & approval tests
    ├── test_runtime.py               # Offline loop, self-correction, & trace tests
    └── test_observability.py         # Anonymization, topology, diff, & redaction tests
```

---

## Quickstart

Requires **Python 3.12+** and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install dependencies
uv sync

# Run the test suite
uv run pytest

# Run linting
uv run ruff check .
```

### Inspecting the Synthetic Wallet Fixture

```python
from talos_wallet.models import OperationFilter
from talos_wallet.tools import inspect_wallet_summary, query_account_operations

# 1. Cheap, redacted posture overview (no xpubs, raw addresses, or exact balances)
posture = inspect_wallet_summary("fixtures/synthetic_app.json")
print(posture.model_dump_json(indent=2))

# 2. Bounded drill-down into a specific account's redacted operations
dust_with_extra = query_account_operations(
    "fixtures/synthetic_app.json",
    OperationFilter(account_ref="acct_003", has_extra=True, max_value_sat=546),
)
print(dust_with_extra.model_dump_json(indent=2))
```

---

## Roadmap

- [x] **Milestone 1 — Deterministic Security Core**
  Strict Pydantic v2 contracts (`extra="forbid"`), `WalletParser` port, fail-fast `StdlibJsonWalletParser`, redaction-enforced `inspect_wallet_summary` & `query_account_operations` tools, synthetic fixture, and unit test suite.
- [x] **Milestone 2 — Raw LLM Tool-Calling Loop**
  Minimal, framework-free investigation runtime (`src/talos_wallet/runtime/`) wiring allowlisted tool schemas to an OpenAI-compatible LLM (tested live on Hugging Face Inference Providers) with step budgets, split error policy, execution tracing, and offline tests.
- [x] **Milestone 2.5 — Observability, Trace Anonymization & Mutation-Verified Tests**
  Structured per-step telemetry (`RunMetadata`, `StepTrace`), scrub-on-write JSON trace persistence & anonymization, PathForge-style behavioral topology checker (`evaluate_topology`), semantic run diffing (`diff_runs`), redaction leak auditing (`audit_redaction`), and a trimmed, mutation-verified test suite.
- [x] **Milestone 3 — Advisory & Release-Note Tools**
  Read-only ingestion and deterministic semver matching for synthetic multi-class threat-intelligence advisories (`lookup_advisories`), component alias normalization, `since_version` silent-patch changelog inspection (`get_release_notes`), and redacted EVM/ERC-20 token approval inspection (`inspect_token_approvals`).
- [ ] **Milestone 4 — Stateful Multi-Step Investigation**
  Persistent investigation state, hypothesis tracking, evidence citation, and deterministic cross-checks across multiple triggers.
- [ ] **Milestone 5 — Deterministic vs. Agentic Evaluation Suite**
  Benchmark harness measuring recall, precision, false-alarm rate, token cost, and redaction compliance across planted security scenarios—comparing pure rule baselines against agentic runs.
- [ ] **Milestone 6+ — Agent Framework Comparison**
  Side-by-side adapter implementations (raw loop vs. orchestration frameworks) over the same unchanged Milestone 1 core, benchmarked on the Milestone 5 eval suite.
