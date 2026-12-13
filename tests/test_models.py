"""High-signal tests for talos_wallet.models domain invariants and redaction wall."""

import pytest
from pydantic import BaseModel, ValidationError

from talos_wallet.models import (
    AccountPosture,
    DevicePosture,
    InstalledApp,
    OperationFilter,
    OperationQueryResult,
    RedactedOperation,
    RiskySettings,
    ScriptType,
    ValueBucket,
    WalletPosture,
)

_VALID_ACCOUNT: dict[str, object] = {
    "account_ref": "acct_001",
    "currency_id": "bitcoin",
    "derivation_mode": "native_segwit",
    "script_type": ScriptType.NATIVE_SEGWIT,
    "has_nonzero_balance": True,
    "operations_count": 3,
    "address_reuse_count": 0,
}

_VALID_OP: dict[str, object] = {
    "op_type": "IN",
    "block_height": 840000,
    "date": "2024-04-20T00:09:27Z",
    "value_bucket": ValueBucket.SMALL,
}


@pytest.mark.parametrize(
    ("model_cls", "base_payload", "extra_field", "extra_value"),
    [
        (AccountPosture, _VALID_ACCOUNT, "xpub", "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiK"),
        (AccountPosture, _VALID_ACCOUNT, "freshAddress", "bc1qxy2kgdygjrsqtzq2n0yrf"),
        (AccountPosture, _VALID_ACCOUNT, "balance", "100000000"),
        (RedactedOperation, _VALID_OP, "senders", ["bc1qsender00000000000000000"]),
        (RedactedOperation, _VALID_OP, "recipients", ["bc1qrecipient00000000000"]),
        (RedactedOperation, _VALID_OP, "extra", {"raw_memo": "secret"}),
        (RedactedOperation, _VALID_OP, "value", 546),
        (RedactedOperation, _VALID_OP, "hash", "deadbeef"),
        (InstalledApp, {"name": "Bitcoin", "version": "2.2.1"}, "hash", "abc"),
        (RiskySettings, {"developer_mode": True}, "pin", "1234"),
        (DevicePosture, {"model_id": "nanoX"}, "seed_id", "leaked"),
        (WalletPosture, {}, "raw_json", "{}"),
        (OperationFilter, {"account_ref": "acct_001"}, "address", "bc1q..."),
        (
            OperationQueryResult,
            {"account_ref": "acct_001", "total_matched": 0, "truncated": False},
            "xpub",
            "xpub_leaked",
        ),
    ],
)
def test_redaction_wall_forbids_extra_fields(
    model_cls: type[BaseModel],
    base_payload: dict[str, object],
    extra_field: str,
    extra_value: object,
) -> None:
    with pytest.raises(ValidationError) as exc_info:
        model_cls.model_validate({**base_payload, extra_field: extra_value})
    assert exc_info.value.errors()[0]["type"] == "extra_forbidden"


@pytest.mark.parametrize("invalid_limit", [0, -1, 51])
def test_operation_filter_limit_bounds(invalid_limit: int) -> None:
    assert OperationFilter(account_ref="acct_001").limit == 20
    assert OperationFilter(account_ref="acct_001", limit=1).limit == 1
    assert OperationFilter(account_ref="acct_001", limit=50).limit == 50

    with pytest.raises(ValidationError):
        OperationFilter(account_ref="acct_001", limit=invalid_limit)


def test_operation_filter_block_range_contract() -> None:
    equal_bounds = OperationFilter(
        account_ref="acct_001", min_block=840000, max_block=840000
    )
    assert equal_bounds.min_block == 840000

    with pytest.raises(ValidationError, match="min_block"):
        OperationFilter(account_ref="acct_001", min_block=850000, max_block=840000)
