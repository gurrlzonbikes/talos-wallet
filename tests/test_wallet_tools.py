"""Unit tests for wallet parsers and inspection tools."""

import copy
import json
from pathlib import Path

import pytest

from talos_wallet.models import (
    InstalledApp,
    OperationFilter,
    ScriptType,
    ValueBucket,
)
from talos_wallet.parsers import StdlibJsonWalletParser, WalletParseError
from talos_wallet.tools import inspect_wallet_summary, query_account_operations

FIXTURE_PATH = (
    Path(__file__).resolve().parent.parent / "fixtures" / "synthetic_app.json"
)


def _load_fixture_dict() -> dict[str, object]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _write_json(tmp_path: Path, payload: object, name: str = "app.json") -> Path:
    file_path = tmp_path / name
    file_path.write_text(json.dumps(payload), encoding="utf-8")
    return file_path


def test_inspect_wallet_summary_on_synthetic_fixture() -> None:
    posture = inspect_wallet_summary(FIXTURE_PATH)

    assert posture.desktop_app_version == "2.89.0"
    assert posture.parse_warnings == []

    assert posture.risky_settings.allow_debug_apps is False
    assert posture.risky_settings.allow_experimental_apps is True
    assert posture.risky_settings.developer_mode is False

    assert posture.device is not None
    assert posture.device.model_id == "nanoX"
    assert posture.device.se_version == "2.8.0"
    assert posture.device.mcu_version == "2.40.3"
    assert posture.device.bootloader_version == "1.26.3"
    assert posture.device.has_dev_firmware is False
    assert posture.device.installed_apps == [
        InstalledApp(name="Bitcoin", version="2.2.1"),
        InstalledApp(name="Ethereum", version="1.10.4"),
    ]

    assert len(posture.accounts) == 3

    acct1, acct2, acct3 = posture.accounts

    assert acct1.account_ref == "acct_001"
    assert acct1.currency_id == "bitcoin"
    assert acct1.derivation_mode == ""
    assert acct1.derivation_path_prefix == "44'/0'/0'"
    assert acct1.script_type is ScriptType.LEGACY
    assert acct1.has_nonzero_balance is True
    assert acct1.operations_count == 3
    assert acct1.address_reuse_count == 1
    assert acct1.has_extra_metadata is False
    assert acct1.schema_anomalies == []

    assert acct2.account_ref == "acct_002"
    assert acct2.currency_id == "bitcoin"
    assert acct2.derivation_mode == "native_segwit"
    assert acct2.derivation_path_prefix == "84'/0'/0'"
    assert acct2.script_type is ScriptType.NATIVE_SEGWIT
    assert acct2.has_nonzero_balance is True
    assert acct2.operations_count == 2
    assert acct2.address_reuse_count == 0
    assert acct2.has_extra_metadata is False
    assert acct2.schema_anomalies == []

    assert acct3.account_ref == "acct_003"
    assert acct3.currency_id == "bitcoin"
    assert acct3.derivation_mode == "taproot"
    assert acct3.derivation_path_prefix == "86'/0'/0'"
    assert acct3.script_type is ScriptType.TAPROOT
    assert acct3.has_nonzero_balance is True
    assert acct3.operations_count == 2
    assert acct3.address_reuse_count == 0
    assert acct3.has_extra_metadata is True
    assert acct3.schema_anomalies == []


def test_zero_sensitive_strings_leak_in_summary_or_operation_queries() -> None:
    raw = _load_fixture_dict()
    accounts = raw["data"]["accounts"]  # type: ignore[index]

    sensitive_strings: set[str] = set()
    for acct_entry in accounts:  # type: ignore[union-attr]
        acct = acct_entry["data"]
        sensitive_strings.add(acct["id"])
        sensitive_strings.add(acct["seedIdentifier"])
        sensitive_strings.add(acct["xpub"])
        sensitive_strings.add(acct["freshAddress"])
        for op in acct["operations"]:
            sensitive_strings.add(op["id"])
            sensitive_strings.add(op["hash"])
            sensitive_strings.update(op["senders"])
            sensitive_strings.update(op["recipients"])
            for extra_val in op["extra"].values():
                sensitive_strings.add(str(extra_val))

    assert "synthetic-ord-001" in sensitive_strings

    posture = inspect_wallet_summary(str(FIXTURE_PATH))
    posture_json = posture.model_dump_json()

    query_jsons = [
        query_account_operations(
            FIXTURE_PATH, OperationFilter(account_ref=acct.account_ref)
        ).model_dump_json()
        for acct in posture.accounts
    ]

    for secret in sensitive_strings:
        assert secret not in posture_json, (
            f"Sensitive string leaked in posture: {secret}"
        )
        for q_json in query_jsons:
            assert secret not in q_json, f"Sensitive string leaked in query: {secret}"


def test_query_account_operations_filters_and_buckets() -> None:
    # Filter by op_type on acct_001
    in_ops = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_001", op_type="IN")
    )
    assert in_ops.account_ref == "acct_001"
    assert in_ops.total_matched == 2
    assert in_ops.truncated is False
    assert [op.block_height for op in in_ops.operations] == [810000, 815000]
    assert all(op.op_type == "IN" for op in in_ops.operations)
    assert all(op.value_bucket is ValueBucket.SMALL for op in in_ops.operations)

    # Filter by min_block / max_block on acct_001
    block_window = query_account_operations(
        FIXTURE_PATH,
        OperationFilter(account_ref="acct_001", min_block=812000, max_block=820000),
    )
    assert block_window.total_matched == 2
    assert [op.block_height for op in block_window.operations] == [815000, 820000]

    # Filter by has_extra=True and max_value_sat=546 on acct_003
    dust_extra = query_account_operations(
        FIXTURE_PATH,
        OperationFilter(
            account_ref="acct_003",
            has_extra=True,
            max_value_sat=546,
        ),
    )
    assert dust_extra.total_matched == 1
    assert dust_extra.truncated is False
    assert len(dust_extra.operations) == 1
    op = dust_extra.operations[0]
    assert op.op_type == "IN"
    assert op.block_height == 840000
    assert op.value_bucket is ValueBucket.DUST
    assert op.has_extra is True
    assert op.extra_keys == ["inscriptionId", "note"]

    # Filter by has_extra=False on acct_003
    non_extra = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_003", has_extra=False)
    )
    assert non_extra.total_matched == 1
    assert non_extra.operations[0].op_type == "OUT"
    assert non_extra.operations[0].value_bucket is ValueBucket.MEDIUM
    assert non_extra.operations[0].extra_keys == []

    # Value buckets MEDIUM and LARGE on acct_002
    segwit_ops = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_002")
    )
    assert [op.value_bucket for op in segwit_ops.operations] == [
        ValueBucket.MEDIUM,
        ValueBucket.LARGE,
    ]


def test_query_account_operations_limit_and_truncated() -> None:
    truncated_res = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_001", limit=1)
    )
    assert truncated_res.total_matched == 3
    assert truncated_res.truncated is True
    assert len(truncated_res.operations) == 1

    exact_res = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_001", limit=3)
    )
    assert exact_res.total_matched == 3
    assert exact_res.truncated is False
    assert len(exact_res.operations) == 3


def test_nested_segwit_account_parsing(tmp_path: Path) -> None:
    payload = {
        "data": {
            "settings": {},
            "accounts": [
                {
                    "data": {
                        "currencyId": "bitcoin",
                        "derivationMode": "segwit",
                        "freshAddress": "3SyntheticNestedSegwitAddr000000001",
                        "freshAddressPath": "49'/0'/0'/0/0",
                        "balance": "0",
                        "operations": [],
                    }
                }
            ],
        }
    }
    path = _write_json(tmp_path, payload)
    posture = inspect_wallet_summary(path, parser=StdlibJsonWalletParser())
    assert len(posture.accounts) == 1
    acct = posture.accounts[0]
    assert acct.script_type is ScriptType.NESTED_SEGWIT
    assert acct.derivation_path_prefix == "49'/0'/0'"
    assert acct.has_nonzero_balance is False


def test_fail_fast_on_missing_file_and_invalid_json(tmp_path: Path) -> None:
    with pytest.raises(WalletParseError):
        inspect_wallet_summary(tmp_path / "does_not_exist.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(WalletParseError):
        inspect_wallet_summary(bad_json)


@pytest.mark.parametrize(
    ("payload", "expected_field"),
    [
        ({}, "data"),
        ({"data": "not-a-dict"}, "data"),
        ({"data": {}}, "data.accounts"),
        ({"data": {"accounts": "not-a-list"}}, "data.accounts"),
        ({"data": {"accounts": [{}]}}, "data"),
        (
            {
                "data": {
                    "accounts": [{"data": {"derivationMode": "", "operations": []}}]
                }
            },
            "currencyId",
        ),
        (
            {
                "data": {
                    "accounts": [{"data": {"currencyId": "bitcoin", "operations": []}}]
                }
            },
            "derivationMode",
        ),
        (
            {
                "data": {
                    "accounts": [
                        {
                            "data": {
                                "currencyId": "bitcoin",
                                "derivationMode": "",
                                "operations": "not-a-list",
                            }
                        }
                    ]
                }
            },
            "operations",
        ),
    ],
)
def test_fail_fast_on_missing_or_malformed_structure(
    tmp_path: Path, payload: dict[str, object], expected_field: str
) -> None:
    path = _write_json(tmp_path, payload)
    with pytest.raises(WalletParseError) as exc_info:
        inspect_wallet_summary(path)
    assert exc_info.value.field == expected_field


def test_fail_fast_on_conflicting_derivation_mode_vs_path(tmp_path: Path) -> None:
    payload = copy.deepcopy(_load_fixture_dict())
    # Account 2 is native_segwit (expects 84'); set path to legacy 44'
    payload["data"]["accounts"][1]["data"]["freshAddressPath"] = "44'/0'/0'/0/0"  # type: ignore[index]
    path = _write_json(tmp_path, payload)

    with pytest.raises(WalletParseError) as exc_info:
        inspect_wallet_summary(path)
    assert exc_info.value.account_index == 1
    assert exc_info.value.field == "freshAddressPath"


def test_fail_fast_on_conflicting_derivation_mode_vs_address_prefix(
    tmp_path: Path,
) -> None:
    payload = copy.deepcopy(_load_fixture_dict())
    # Account 3 is taproot (expects bc1p); set address to native segwit bc1q
    payload["data"]["accounts"][2]["data"]["freshAddress"] = (  # type: ignore[index]
        "bc1qwrongprefix000000000000000000000000000"
    )
    path = _write_json(tmp_path, payload)

    with pytest.raises(WalletParseError) as exc_info:
        inspect_wallet_summary(path)
    assert exc_info.value.account_index == 2
    assert exc_info.value.field == "freshAddress"


def test_fail_fast_on_unknown_account_ref() -> None:
    with pytest.raises(WalletParseError) as exc_info:
        query_account_operations(FIXTURE_PATH, OperationFilter(account_ref="acct_999"))
    assert exc_info.value.field == "account_ref"


def test_missing_or_null_last_seen_device_warns_without_raising(
    tmp_path: Path,
) -> None:
    # Missing lastSeenDevice
    payload_missing = copy.deepcopy(_load_fixture_dict())
    del payload_missing["data"]["settings"]["lastSeenDevice"]  # type: ignore[index]
    path_missing = _write_json(tmp_path, payload_missing, "missing_device.json")

    posture_missing = inspect_wallet_summary(path_missing)
    assert posture_missing.device is None
    assert len(posture_missing.parse_warnings) == 1
    assert "lastSeenDevice" in posture_missing.parse_warnings[0]

    # Explicit null lastSeenDevice
    payload_null = copy.deepcopy(_load_fixture_dict())
    payload_null["data"]["settings"]["lastSeenDevice"] = None  # type: ignore[index]
    path_null = _write_json(tmp_path, payload_null, "null_device.json")

    posture_null = inspect_wallet_summary(path_null)
    assert posture_null.device is None
    assert len(posture_null.parse_warnings) == 1

    # Empty apps list on lastSeenDevice
    payload_empty_apps = copy.deepcopy(_load_fixture_dict())
    payload_empty_apps["data"]["settings"]["lastSeenDevice"]["apps"] = []  # type: ignore[index]
    path_empty_apps = _write_json(tmp_path, payload_empty_apps, "empty_apps.json")

    posture_empty_apps = inspect_wallet_summary(path_empty_apps)
    assert posture_empty_apps.device is not None
    assert posture_empty_apps.device.installed_apps == []
    assert posture_empty_apps.parse_warnings == []
