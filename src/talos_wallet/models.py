"""Strict Pydantic v2 data contracts for talos-wallet."""

from enum import StrEnum
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = [
    "AccountPosture",
    "DevicePosture",
    "InstalledApp",
    "OperationFilter",
    "OperationQueryResult",
    "RedactedOperation",
    "RiskySettings",
    "ScriptType",
    "ValueBucket",
    "WalletPosture",
]


class ScriptType(StrEnum):
    """Bitcoin script type classification."""

    LEGACY = "legacy"
    NESTED_SEGWIT = "nested_segwit"
    NATIVE_SEGWIT = "native_segwit"
    TAPROOT = "taproot"
    UNKNOWN = "unknown"


class ValueBucket(StrEnum):
    """Coarse value bucket for redacted operations."""

    DUST = "dust"
    SMALL = "small"
    MEDIUM = "medium"
    LARGE = "large"


class InstalledApp(BaseModel):
    """Application installed on a hardware wallet device."""

    model_config = ConfigDict(extra="forbid")

    name: str
    version: str


class RiskySettings(BaseModel):
    """Security-sensitive desktop or device settings."""

    model_config = ConfigDict(extra="forbid")

    allow_debug_apps: bool = False
    allow_experimental_apps: bool = False
    developer_mode: bool = False


class DevicePosture(BaseModel):
    """Hardware wallet device posture metadata."""

    model_config = ConfigDict(extra="forbid")

    model_id: str
    se_version: str | None = None
    mcu_version: str | None = None
    bootloader_version: str | None = None
    has_dev_firmware: bool = False
    installed_apps: list[InstalledApp] = Field(default_factory=list)


class AccountPosture(BaseModel):
    """Redacted security posture for a single wallet account."""

    model_config = ConfigDict(extra="forbid")

    account_ref: str
    currency_id: str
    derivation_mode: str
    derivation_path_prefix: str | None = None
    script_type: ScriptType
    has_nonzero_balance: bool
    operations_count: int = Field(ge=0)
    address_reuse_count: int = Field(ge=0)
    has_extra_metadata: bool = False
    schema_anomalies: list[str] = Field(default_factory=list)


class WalletPosture(BaseModel):
    """Top-level redacted wallet security posture."""

    model_config = ConfigDict(extra="forbid")

    desktop_app_version: str | None = None
    device: DevicePosture | None = None
    risky_settings: RiskySettings = Field(default_factory=RiskySettings)
    accounts: list[AccountPosture] = Field(default_factory=list)
    parse_warnings: list[str] = Field(default_factory=list)


class OperationFilter(BaseModel):
    """Bounded query filter for redacted account operations."""

    model_config = ConfigDict(extra="forbid")

    account_ref: str
    op_type: Literal["IN", "OUT"] | None = None
    min_block: int | None = Field(default=None, ge=0)
    max_block: int | None = Field(default=None, ge=0)
    has_extra: bool | None = None
    max_value_sat: int | None = Field(default=None, ge=0)
    limit: int = Field(default=20, ge=1, le=50)

    @model_validator(mode="after")
    def _validate_block_range(self) -> Self:
        if (
            self.min_block is not None
            and self.max_block is not None
            and self.min_block > self.max_block
        ):
            raise ValueError("min_block must be less than or equal to max_block")
        return self


class RedactedOperation(BaseModel):
    """Redacted representation of a single account operation."""

    model_config = ConfigDict(extra="forbid")

    op_type: Literal["IN", "OUT"]
    block_height: int | None = None
    date: str
    value_bucket: ValueBucket
    has_extra: bool = False
    extra_keys: list[str] = Field(default_factory=list)


class OperationQueryResult(BaseModel):
    """Paginated/bounded query result of redacted operations."""

    model_config = ConfigDict(extra="forbid")

    account_ref: str
    total_matched: int = Field(ge=0)
    truncated: bool
    operations: list[RedactedOperation] = Field(default_factory=list)
