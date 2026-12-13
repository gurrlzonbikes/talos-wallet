"""High-signal tests for wallet parsing, redaction, and operation queries."""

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
from talos_wallet.parsers import WalletParseError
from talos_wallet.tools import (
    inspect_token_approvals,
    inspect_wallet_summary,
    query_account_operations,
)

FIXTURE_PATH = (
    Path(__file__).resolve().parent.parent / "fixtures" / "synthetic_app.json"
)


def _load_fixture_dict() -> dict[str, object]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _write_json(tmp_path: Path, payload: object, name: str = "app.json") -> Path:
    file_path = tmp_path / name
    file_path.write_text(json.dumps(payload), encoding="utf-8")
    return file_path


def test_inspect_wallet_summary_multi_account_and_nested_segwit(
    tmp_path: Path,
) -> None:
    posture = inspect_wallet_summary(FIXTURE_PATH)

    assert posture.desktop_app_version == "2.89.0"
    assert posture.parse_warnings == []
    assert posture.risky_settings.model_dump() == {
        "allow_debug_apps": False,
        "allow_experimental_apps": True,
        "developer_mode": False,
    }
    assert posture.device is not None
    assert (posture.device.model_id, posture.device.se_version) == ("nanoX", "2.8.0")
    assert (posture.device.mcu_version, posture.device.bootloader_version) == (
        "2.40.3",
        "1.26.3",
    )
    assert posture.device.has_dev_firmware is False
    assert posture.device.installed_apps == [
        InstalledApp(name="Bitcoin", version="2.2.1"),
        InstalledApp(name="Ethereum", version="1.10.4"),
    ]

    summary_rows = [
        (
            a.account_ref,
            a.currency_id,
            a.script_type,
            a.derivation_path_prefix,
            a.has_nonzero_balance,
            a.operations_count,
            a.out_operations_count,
            a.creation_date,
            a.address_reuse_count,
            a.has_extra_metadata,
        )
        for a in posture.accounts
    ]
    assert summary_rows == [
        (
            "acct_001",
            "bitcoin",
            ScriptType.LEGACY,
            "44'/0'/0'",
            True,
            3,
            1,
            None,
            1,
            False,
        ),
        (
            "acct_002",
            "bitcoin",
            ScriptType.NATIVE_SEGWIT,
            "84'/0'/0'",
            True,
            2,
            0,
            None,
            0,
            False,
        ),
        (
            "acct_003",
            "bitcoin",
            ScriptType.TAPROOT,
            "86'/0'/0'",
            True,
            3,
            2,
            None,
            0,
            True,
        ),
        (
            "acct_004",
            "ethereum",
            ScriptType.UNKNOWN,
            "44'/60'/0'",
            True,
            0,
            0,
            "2023-08-01T00:00:00Z",
            0,
            False,
        ),
    ]

    nested_path = _write_json(
        tmp_path,
        {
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
        },
    )
    nested = inspect_wallet_summary(nested_path).accounts[0]
    assert nested.script_type is ScriptType.NESTED_SEGWIT
    assert nested.derivation_path_prefix == "49'/0'/0'"
    assert nested.has_nonzero_balance is False


def test_zero_sensitive_strings_leak_across_tools() -> None:
    raw = _load_fixture_dict()
    accounts = raw["data"]["accounts"]  # type: ignore[index]

    sensitive: set[str] = set()
    for acct_entry in accounts:  # type: ignore[union-attr]
        acct = acct_entry["data"]
        sensitive.update(
            {acct["id"], acct["seedIdentifier"], acct["xpub"], acct["freshAddress"]}
        )
        for op in acct["operations"]:
            sensitive.update({op["id"], op["hash"], *op["senders"], *op["recipients"]})
            sensitive.update(str(v) for v in op["extra"].values())
        for approval in acct.get("approvals", []):
            for addr_key in ("token_address", "spender_address"):
                if addr_key in approval:
                    sensitive.add(approval[addr_key])

    assert "synthetic-ord-001" in sensitive
    assert "0xSyntheticAccount000000000000000000000004" in sensitive

    posture = inspect_wallet_summary(str(FIXTURE_PATH))
    outputs = [
        posture.model_dump_json(),
        *(
            query_account_operations(
                FIXTURE_PATH, OperationFilter(account_ref=acct.account_ref)
            ).model_dump_json()
            for acct in posture.accounts
        ),
        *(
            inspect_token_approvals(FIXTURE_PATH, acct.account_ref).model_dump_json()
            for acct in posture.accounts
        ),
    ]
    for secret in sensitive:
        for payload in outputs:
            assert secret not in payload, f"Sensitive string leaked: {secret}"


def test_query_account_operations_filters_and_buckets() -> None:
    in_ops = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_001", op_type="IN")
    )
    assert in_ops.total_matched == 2
    assert [op.block_height for op in in_ops.operations] == [810000, 815000]
    assert [op.value_bucket for op in in_ops.operations] == [
        ValueBucket.SMALL,
        ValueBucket.SMALL,
    ]

    window = query_account_operations(
        FIXTURE_PATH,
        OperationFilter(account_ref="acct_001", min_block=812000, max_block=820000),
    )
    assert [op.block_height for op in window.operations] == [815000, 820000]

    dust_extra = query_account_operations(
        FIXTURE_PATH,
        OperationFilter(account_ref="acct_003", has_extra=True, max_value_sat=546),
    )
    assert dust_extra.total_matched == 1
    assert dust_extra.operations[0].value_bucket is ValueBucket.DUST
    assert dust_extra.operations[0].extra_keys == ["inscriptionId", "note"]

    dust_only = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_003", max_value_sat=546)
    )
    assert dust_only.total_matched == 1
    assert dust_only.operations[0].value_bucket is ValueBucket.DUST

    non_extra = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_003", has_extra=False)
    )
    assert non_extra.total_matched == 2
    assert [op.op_type for op in non_extra.operations] == ["OUT", "OUT"]
    assert [op.value_bucket for op in non_extra.operations] == [
        ValueBucket.MEDIUM,
        ValueBucket.MEDIUM,
    ]

    segwit_ops = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_002")
    )
    assert [op.value_bucket for op in segwit_ops.operations] == [
        ValueBucket.MEDIUM,
        ValueBucket.LARGE,
    ]


def test_query_account_operations_limit_truncation_and_unknown_ref() -> None:
    truncated = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_001", limit=1)
    )
    assert (
        truncated.total_matched,
        truncated.truncated,
        len(truncated.operations),
    ) == (
        3,
        True,
        1,
    )

    exact = query_account_operations(
        FIXTURE_PATH, OperationFilter(account_ref="acct_001", limit=3)
    )
    assert (exact.total_matched, exact.truncated, len(exact.operations)) == (
        3,
        False,
        3,
    )

    with pytest.raises(WalletParseError) as exc_info:
        query_account_operations(FIXTURE_PATH, OperationFilter(account_ref="acct_999"))
    assert exc_info.value.field == "account_ref"


@pytest.mark.parametrize(
    ("raw_content", "expected_field"),
    [
        (None, None),  # missing file
        ("{not valid json", None),
        (json.dumps({}), "data"),
        (json.dumps({"data": {}}), "data.accounts"),
        (json.dumps({"data": {"accounts": [{}]}}), "data"),
        (
            json.dumps(
                {
                    "data": {
                        "accounts": [{"data": {"derivationMode": "", "operations": []}}]
                    }
                }
            ),
            "currencyId",
        ),
        (
            json.dumps(
                {
                    "data": {
                        "accounts": [
                            {"data": {"currencyId": "bitcoin", "operations": []}}
                        ]
                    }
                }
            ),
            "derivationMode",
        ),
        (
            json.dumps(
                {
                    "data": {
                        "accounts": [
                            {
                                "data": {
                                    "currencyId": "bitcoin",
                                    "derivationMode": "",
                                    "operations": "bad",
                                }
                            }
                        ]
                    }
                }
            ),
            "operations",
        ),
    ],
)
def test_fail_fast_on_malformed_wallet_inputs(
    tmp_path: Path, raw_content: str | None, expected_field: str | None
) -> None:
    path = tmp_path / "wallet.json"
    if raw_content is not None:
        path.write_text(raw_content, encoding="utf-8")

    with pytest.raises(WalletParseError) as exc_info:
        inspect_wallet_summary(path)
    if expected_field is not None:
        assert exc_info.value.field == expected_field


@pytest.mark.parametrize(
    ("account_index", "account_ref", "field", "bad_value"),
    [
        (1, "acct_002", "freshAddressPath", "44'/0'/0'/0/0"),
        (2, "acct_003", "freshAddress", "bc1qwrongprefix000000000000000000000000000"),
    ],
)
def test_fail_fast_on_derivation_mode_conflicts(
    tmp_path: Path,
    account_index: int,
    account_ref: str,
    field: str,
    bad_value: str,
) -> None:
    payload = copy.deepcopy(_load_fixture_dict())
    payload["data"]["accounts"][account_index]["data"][field] = bad_value  # type: ignore[index]
    path = _write_json(tmp_path, payload)

    with pytest.raises(WalletParseError) as summary_exc:
        inspect_wallet_summary(path)
    assert (summary_exc.value.account_index, summary_exc.value.field) == (
        account_index,
        field,
    )

    with pytest.raises(WalletParseError) as query_exc:
        query_account_operations(path, OperationFilter(account_ref=account_ref))
    assert (query_exc.value.account_index, query_exc.value.field) == (
        account_index,
        field,
    )


@pytest.mark.parametrize("mode", ["missing", "null", "empty_apps"])
def test_optional_last_seen_device_warns_without_raising(
    tmp_path: Path, mode: str
) -> None:
    payload = copy.deepcopy(_load_fixture_dict())
    settings = payload["data"]["settings"]  # type: ignore[index]
    if mode == "missing":
        del settings["lastSeenDevice"]
    elif mode == "null":
        settings["lastSeenDevice"] = None
    else:
        settings["lastSeenDevice"]["apps"] = []

    posture = inspect_wallet_summary(_write_json(tmp_path, payload, f"{mode}.json"))
    if mode == "empty_apps":
        assert posture.device is not None
        assert posture.device.installed_apps == []
        assert posture.parse_warnings == []
    else:
        assert posture.device is None
        assert len(posture.parse_warnings) == 1
        assert "lastSeenDevice" in posture.parse_warnings[0]
