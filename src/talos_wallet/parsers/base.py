"""Base parser protocol and error types for talos-wallet."""

from pathlib import Path
from typing import Protocol

from talos_wallet.models import (
    OperationFilter,
    OperationQueryResult,
    TokenApprovalQueryResult,
    WalletPosture,
)

__all__ = [
    "WalletParseError",
    "WalletParser",
]


class WalletParseError(Exception):
    """Raised when a wallet export fails fail-fast validation or parsing."""

    def __init__(
        self,
        message: str,
        account_index: int | None = None,
        field: str | None = None,
    ) -> None:
        self.message = message
        self.account_index = account_index
        self.field = field
        details: list[str] = []
        if account_index is not None:
            details.append(f"account_index={account_index}")
        if field is not None:
            details.append(f"field={field}")
        formatted = f"{message} ({', '.join(details)})" if details else message
        super().__init__(formatted)


class WalletParser(Protocol):
    """Protocol for wallet export parsers."""

    def parse_summary(self, path: Path) -> WalletPosture:
        """Parse a wallet export into a redacted WalletPosture."""
        ...

    def query_operations(
        self, path: Path, query: OperationFilter
    ) -> OperationQueryResult:
        """Query redacted operations for a single account."""
        ...

    def parse_approvals(self, path: Path, account_ref: str) -> TokenApprovalQueryResult:
        """Parse redacted token approvals for a single account."""
        ...
