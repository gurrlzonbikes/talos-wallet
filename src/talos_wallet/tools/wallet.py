"""Pure, framework-free wallet inspection tools."""

from pathlib import Path

from talos_wallet.models import (
    OperationFilter,
    OperationQueryResult,
    TokenApprovalQueryResult,
    WalletPosture,
)
from talos_wallet.parsers import StdlibJsonWalletParser, WalletParser

__all__ = [
    "inspect_token_approvals",
    "inspect_wallet_summary",
    "query_account_operations",
]


def inspect_wallet_summary(
    wallet_path: str | Path,
    parser: WalletParser | None = None,
) -> WalletPosture:
    """Parse a wallet export into a strictly redacted WalletPosture summary."""
    active_parser: WalletParser = (
        parser if parser is not None else StdlibJsonWalletParser()
    )
    return active_parser.parse_summary(Path(wallet_path))


def query_account_operations(
    wallet_path: str | Path,
    query: OperationFilter,
    parser: WalletParser | None = None,
) -> OperationQueryResult:
    """Query bounded, redacted operations for a single wallet account."""
    active_parser: WalletParser = (
        parser if parser is not None else StdlibJsonWalletParser()
    )
    return active_parser.query_operations(Path(wallet_path), query)


def inspect_token_approvals(
    wallet_path: str | Path,
    account_ref: str,
    parser: WalletParser | None = None,
) -> TokenApprovalQueryResult:
    """Inspect redacted token approvals for a single wallet account."""
    active_parser: WalletParser = (
        parser if parser is not None else StdlibJsonWalletParser()
    )
    return active_parser.parse_approvals(Path(wallet_path), account_ref)
