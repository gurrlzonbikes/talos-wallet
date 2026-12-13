"""Unit tests for strict Pydantic v2 data contracts in talos_wallet.models."""

import pytest
from pydantic import ValidationError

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


def test_wallet_posture_valid_construction_and_json_round_trip() -> None:
    posture = WalletPosture(
        desktop_app_version="2.89.0",
        device=DevicePosture(
            model_id="nanoSP",
            se_version="1.1.2",
            mcu_version="1.12",
            bootloader_version="1.16",
            has_dev_firmware=False,
            installed_apps=[
                InstalledApp(name="Bitcoin", version="2.2.1"),
                InstalledApp(name="Ethereum", version="1.10.4"),
            ],
        ),
        risky_settings=RiskySettings(
            allow_debug_apps=False,
            allow_experimental_apps=True,
            developer_mode=False,
        ),
        accounts=[
            AccountPosture(
                account_ref="acct_001",
                currency_id="bitcoin",
                derivation_mode="native_segwit",
                derivation_path_prefix="84'/0'/0'",
                script_type=ScriptType.NATIVE_SEGWIT,
                has_nonzero_balance=True,
                operations_count=42,
                address_reuse_count=1,
                has_extra_metadata=True,
                schema_anomalies=["missing_sync_hash"],
            ),
            AccountPosture(
                account_ref="acct_002",
                currency_id="bitcoin",
                derivation_mode="taproot",
                script_type=ScriptType.TAPROOT,
                has_nonzero_balance=False,
                operations_count=0,
                address_reuse_count=0,
            ),
        ],
        parse_warnings=["skipped malformed backup entry"],
    )

    json_payload = posture.model_dump_json()
    restored = WalletPosture.model_validate_json(json_payload)
    assert restored == posture
    assert restored.accounts[0].script_type is ScriptType.NATIVE_SEGWIT
    assert restored.accounts[1].derivation_path_prefix is None
    assert restored.accounts[1].schema_anomalies == []


def test_wallet_posture_defaults() -> None:
    posture = WalletPosture()
    assert posture.desktop_app_version is None
    assert posture.device is None
    assert posture.risky_settings == RiskySettings(
        allow_debug_apps=False,
        allow_experimental_apps=False,
        developer_mode=False,
    )
    assert posture.accounts == []
    assert posture.parse_warnings == []


def test_operation_query_result_valid_construction_and_json_round_trip() -> None:
    result = OperationQueryResult(
        account_ref="acct_001",
        total_matched=25,
        truncated=True,
        operations=[
            RedactedOperation(
                op_type="IN",
                block_height=840000,
                date="2024-04-20T00:09:27Z",
                value_bucket=ValueBucket.DUST,
                has_extra=True,
                extra_keys=["note", "memo"],
            ),
            RedactedOperation(
                op_type="OUT",
                block_height=None,
                date="2024-04-21T12:00:00Z",
                value_bucket=ValueBucket.LARGE,
            ),
        ],
    )

    json_payload = result.model_dump_json()
    restored = OperationQueryResult.model_validate_json(json_payload)
    assert restored == result
    assert restored.operations[0].value_bucket is ValueBucket.DUST
    assert restored.operations[1].block_height is None
    assert restored.operations[1].has_extra is False
    assert restored.operations[1].extra_keys == []


@pytest.mark.parametrize(
    ("extra_field", "extra_value"),
    [
        (
            "xpub",
            "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz",
        ),
        ("freshAddress", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
        ("balance", "100000000"),
    ],
)
def test_account_posture_forbids_sensitive_extra_fields(
    extra_field: str, extra_value: str
) -> None:
    payload: dict[str, object] = {
        "account_ref": "acct_001",
        "currency_id": "bitcoin",
        "derivation_mode": "native_segwit",
        "script_type": ScriptType.NATIVE_SEGWIT,
        "has_nonzero_balance": True,
        "operations_count": 3,
        "address_reuse_count": 0,
        extra_field: extra_value,
    }
    with pytest.raises(ValidationError) as exc_info:
        AccountPosture.model_validate(payload)
    assert exc_info.value.errors()[0]["type"] == "extra_forbidden"


@pytest.mark.parametrize(
    ("extra_field", "extra_value"),
    [
        ("senders", ["bc1qsender00000000000000000000000000000000"]),
        ("recipients", ["bc1qrecipient000000000000000000000000000"]),
        ("extra", {"raw_memo": "secret"}),
        ("value", 546),
        ("hash", "deadbeef"),
    ],
)
def test_redacted_operation_forbids_sensitive_extra_fields(
    extra_field: str, extra_value: object
) -> None:
    payload: dict[str, object] = {
        "op_type": "IN",
        "block_height": 840000,
        "date": "2024-04-20T00:09:27Z",
        "value_bucket": ValueBucket.SMALL,
        extra_field: extra_value,
    }
    with pytest.raises(ValidationError) as exc_info:
        RedactedOperation.model_validate(payload)
    assert exc_info.value.errors()[0]["type"] == "extra_forbidden"


def test_all_other_models_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        InstalledApp.model_validate(
            {"name": "Bitcoin", "version": "2.2.1", "hash": "abc"}
        )

    with pytest.raises(ValidationError):
        RiskySettings.model_validate({"developer_mode": True, "pin": "1234"})

    with pytest.raises(ValidationError):
        DevicePosture.model_validate({"model_id": "nanoX", "seed_id": "leaked"})

    with pytest.raises(ValidationError):
        WalletPosture.model_validate({"raw_json": "{}"})

    with pytest.raises(ValidationError):
        OperationFilter.model_validate(
            {"account_ref": "acct_001", "address": "bc1q..."}
        )

    with pytest.raises(ValidationError):
        OperationQueryResult.model_validate(
            {
                "account_ref": "acct_001",
                "total_matched": 0,
                "truncated": False,
                "xpub": "xpub_leaked",
            }
        )


def test_operation_filter_defaults_and_valid_bounds() -> None:
    default_filter = OperationFilter(account_ref="acct_001")
    assert default_filter.limit == 20
    assert default_filter.op_type is None
    assert default_filter.min_block is None
    assert default_filter.max_block is None
    assert default_filter.has_extra is None
    assert default_filter.max_value_sat is None

    edge_min = OperationFilter(
        account_ref="acct_001",
        op_type="IN",
        min_block=0,
        max_block=0,
        has_extra=False,
        max_value_sat=0,
        limit=1,
    )
    assert edge_min.limit == 1
    assert edge_min.min_block == 0
    assert edge_min.max_block == 0

    edge_max = OperationFilter(
        account_ref="acct_001",
        op_type="OUT",
        min_block=800000,
        max_block=800000,
        limit=50,
    )
    assert edge_max.limit == 50


@pytest.mark.parametrize("invalid_limit", [0, -1, 51, 100])
def test_operation_filter_rejects_out_of_range_limit(invalid_limit: int) -> None:
    with pytest.raises(ValidationError):
        OperationFilter(account_ref="acct_001", limit=invalid_limit)


def test_operation_filter_rejects_negative_max_value_sat() -> None:
    with pytest.raises(ValidationError):
        OperationFilter(account_ref="acct_001", max_value_sat=-1)


def test_operation_filter_rejects_min_block_greater_than_max_block() -> None:
    with pytest.raises(ValidationError, match="min_block"):
        OperationFilter(account_ref="acct_001", min_block=850000, max_block=840000)


def test_operation_filter_rejects_negative_blocks() -> None:
    with pytest.raises(ValidationError):
        OperationFilter(account_ref="acct_001", min_block=-1)

    with pytest.raises(ValidationError):
        OperationFilter(account_ref="acct_001", max_block=-5)


def test_non_negative_count_constraints() -> None:
    with pytest.raises(ValidationError):
        AccountPosture(
            account_ref="acct_001",
            currency_id="bitcoin",
            derivation_mode="legacy",
            script_type=ScriptType.LEGACY,
            has_nonzero_balance=False,
            operations_count=-1,
            address_reuse_count=0,
        )

    with pytest.raises(ValidationError):
        AccountPosture(
            account_ref="acct_001",
            currency_id="bitcoin",
            derivation_mode="legacy",
            script_type=ScriptType.LEGACY,
            has_nonzero_balance=False,
            operations_count=0,
            address_reuse_count=-1,
        )

    with pytest.raises(ValidationError):
        OperationQueryResult(
            account_ref="acct_001",
            total_matched=-1,
            truncated=False,
        )


def test_enum_values() -> None:
    assert [member.value for member in ScriptType] == [
        "legacy",
        "nested_segwit",
        "native_segwit",
        "taproot",
        "unknown",
    ]
    assert [member.value for member in ValueBucket] == [
        "dust",
        "small",
        "medium",
        "large",
    ]
