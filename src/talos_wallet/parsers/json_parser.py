"""Fail-fast stdlib JSON parser for Ledger-Live-shaped app.json wallet exports."""

import json
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from talos_wallet.models import (
    AccountPosture,
    DevicePosture,
    InstalledApp,
    OperationFilter,
    OperationQueryResult,
    RedactedOperation,
    RiskySettings,
    ScriptType,
    TokenApproval,
    TokenApprovalQueryResult,
    ValueBucket,
    WalletPosture,
)
from talos_wallet.parsers.base import WalletParseError

__all__ = ["StdlibJsonWalletParser"]

_BTC_DERIVATION_SPECS: dict[str, tuple[ScriptType, str, str]] = {
    "": (ScriptType.LEGACY, "44'", "1"),
    "segwit": (ScriptType.NESTED_SEGWIT, "49'", "3"),
    "native_segwit": (ScriptType.NATIVE_SEGWIT, "84'", "bc1q"),
    "taproot": (ScriptType.TAPROOT, "86'", "bc1p"),
}


def _format_account_ref(one_based_index: int) -> str:
    return f"acct_{one_based_index:03d}"


def _extract_path_segments(path_str: str) -> list[str]:
    cleaned = path_str.strip()
    if cleaned.startswith(("m/", "M/")):
        cleaned = cleaned[2:]
    if not cleaned:
        return []
    segments: list[str] = []
    for raw_part in cleaned.split("/"):
        part = raw_part.strip()
        if part.endswith(("h", "H")):
            part = f"{part[:-1]}'"
        segments.append(part)
    return segments


def _extract_derivation_path_prefix(path_str: str) -> str | None:
    segments = _extract_path_segments(path_str)
    hardened: list[str] = []
    for segment in segments:
        if segment.endswith("'"):
            hardened.append(segment)
            if len(hardened) == 3:
                break
        else:
            break
    return "/".join(hardened) if hardened else None


def _parse_int_amount(raw_value: object, *, account_index: int, field: str) -> int:
    if isinstance(raw_value, bool):
        raise WalletParseError(
            f"Expected integer or numeric string for '{field}'",
            account_index=account_index,
            field=field,
        )
    if isinstance(raw_value, int):
        value = raw_value
    elif isinstance(raw_value, str):
        try:
            value = int(raw_value.strip())
        except ValueError as exc:
            raise WalletParseError(
                f"Invalid numeric string for '{field}'",
                account_index=account_index,
                field=field,
            ) from exc
    else:
        raise WalletParseError(
            f"Expected integer or numeric string for '{field}'",
            account_index=account_index,
            field=field,
        )
    if value < 0:
        raise WalletParseError(
            f"Negative value not allowed for '{field}'",
            account_index=account_index,
            field=field,
        )
    return value


def _bucket_value(value_sat: int) -> ValueBucket:
    if value_sat <= 546:
        return ValueBucket.DUST
    if value_sat <= 100_000:
        return ValueBucket.SMALL
    if value_sat <= 10_000_000:
        return ValueBucket.MEDIUM
    return ValueBucket.LARGE


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _parse_optional_bool(value: object, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    return default


class StdlibJsonWalletParser:
    """Strict, fail-fast stdlib JSON parser for Ledger-Live-shaped app.json files."""

    def parse_summary(self, path: Path) -> WalletPosture:
        data, raw_accounts = self._load_wallet_data(path)
        parse_warnings: list[str] = []

        desktop_app_version, device, risky_settings = self._parse_settings(
            data.get("settings"), parse_warnings
        )

        accounts: list[AccountPosture] = []
        for idx, raw_account in enumerate(raw_accounts):
            account_ref = _format_account_ref(idx + 1)
            account_data = self._extract_account_data(raw_account, account_index=idx)
            accounts.append(
                self._parse_account_posture(
                    account_data,
                    account_ref=account_ref,
                    account_index=idx,
                )
            )

        return WalletPosture(
            desktop_app_version=desktop_app_version,
            device=device,
            risky_settings=risky_settings,
            accounts=accounts,
            parse_warnings=parse_warnings,
        )

    def query_operations(
        self, path: Path, query: OperationFilter
    ) -> OperationQueryResult:
        _data, raw_accounts = self._load_wallet_data(path)
        target_index = self._find_account_index(raw_accounts, query.account_ref)

        account_data = self._extract_account_data(
            raw_accounts[target_index], account_index=target_index
        )
        # Enforce the same fail-fast account consistency checks as parse_summary.
        self._resolve_script_type_and_path(account_data, account_index=target_index)

        raw_operations: list[Any] = account_data["operations"]
        matched: list[RedactedOperation] = []

        for raw_op in raw_operations:
            if not isinstance(raw_op, dict):
                raise WalletParseError(
                    "Operation entry must be a JSON object",
                    account_index=target_index,
                    field="operations",
                )

            raw_op_type = raw_op.get("type")
            if not isinstance(raw_op_type, str):
                raise WalletParseError(
                    "Operation missing string 'type'",
                    account_index=target_index,
                    field="operations.type",
                )
            if raw_op_type not in ("IN", "OUT"):
                continue
            op_type: Literal["IN", "OUT"] = "IN" if raw_op_type == "IN" else "OUT"

            raw_block_height = raw_op.get("blockHeight")
            if raw_block_height is None:
                block_height: int | None = None
            elif isinstance(raw_block_height, int) and not isinstance(
                raw_block_height, bool
            ):
                block_height = raw_block_height
            else:
                raise WalletParseError(
                    "Operation 'blockHeight' must be an integer or null",
                    account_index=target_index,
                    field="operations.blockHeight",
                )

            raw_date = raw_op.get("date")
            if not isinstance(raw_date, str):
                raise WalletParseError(
                    "Operation missing string 'date'",
                    account_index=target_index,
                    field="operations.date",
                )

            value_sat = _parse_int_amount(
                raw_op.get("value"),
                account_index=target_index,
                field="operations.value",
            )

            has_extra, extra_keys = self._parse_operation_extra(
                raw_op.get("extra"), account_index=target_index
            )

            if query.op_type is not None and op_type != query.op_type:
                continue
            if query.min_block is not None and (
                block_height is None or block_height < query.min_block
            ):
                continue
            if query.max_block is not None and (
                block_height is None or block_height > query.max_block
            ):
                continue
            if query.has_extra is not None and has_extra != query.has_extra:
                continue
            if query.max_value_sat is not None and value_sat > query.max_value_sat:
                continue

            matched.append(
                RedactedOperation(
                    op_type=op_type,
                    block_height=block_height,
                    date=raw_date,
                    value_bucket=_bucket_value(value_sat),
                    has_extra=has_extra,
                    extra_keys=extra_keys,
                )
            )

        total_matched = len(matched)
        truncated = total_matched > query.limit
        return OperationQueryResult(
            account_ref=query.account_ref,
            total_matched=total_matched,
            truncated=truncated,
            operations=matched[: query.limit],
        )

    def parse_approvals(self, path: Path, account_ref: str) -> TokenApprovalQueryResult:
        _data, raw_accounts = self._load_wallet_data(path)
        target_index = self._find_account_index(raw_accounts, account_ref)

        account_data = self._extract_account_data(
            raw_accounts[target_index], account_index=target_index
        )
        self._resolve_script_type_and_path(account_data, account_index=target_index)

        currency_id: str = account_data["currencyId"]
        raw_approvals = account_data.get("approvals")
        if raw_approvals is None:
            return TokenApprovalQueryResult(
                account_ref=account_ref,
                currency_id=currency_id,
                approvals=[],
            )
        if not isinstance(raw_approvals, list):
            raise WalletParseError(
                "Account 'approvals' must be a list",
                account_index=target_index,
                field="approvals",
            )

        approvals: list[TokenApproval] = []
        for raw_approval in raw_approvals:
            if not isinstance(raw_approval, dict):
                raise WalletParseError(
                    "Approval entry must be a JSON object",
                    account_index=target_index,
                    field="approvals",
                )

            token_symbol = raw_approval.get("token_symbol")
            if not isinstance(token_symbol, str) or not token_symbol:
                raise WalletParseError(
                    "Approval missing non-empty string 'token_symbol'",
                    account_index=target_index,
                    field="approvals.token_symbol",
                )

            spender_label = raw_approval.get("spender_label")
            if not isinstance(spender_label, str) or not spender_label:
                raise WalletParseError(
                    "Approval missing non-empty string 'spender_label'",
                    account_index=target_index,
                    field="approvals.spender_label",
                )

            spender_tag = raw_approval.get("spender_tag")
            if not isinstance(spender_tag, str) or not spender_tag:
                raise WalletParseError(
                    "Approval missing non-empty string 'spender_tag'",
                    account_index=target_index,
                    field="approvals.spender_tag",
                )

            is_unlimited = raw_approval.get("is_unlimited")
            if not isinstance(is_unlimited, bool):
                raise WalletParseError(
                    "Approval missing boolean 'is_unlimited'",
                    account_index=target_index,
                    field="approvals.is_unlimited",
                )

            granted_date = raw_approval.get("granted_date")
            if not isinstance(granted_date, str) or not granted_date:
                raise WalletParseError(
                    "Approval missing non-empty string 'granted_date'",
                    account_index=target_index,
                    field="approvals.granted_date",
                )

            last_used_date = raw_approval.get("last_used_date")
            if last_used_date is not None and not isinstance(last_used_date, str):
                raise WalletParseError(
                    "Approval 'last_used_date' must be a string or null",
                    account_index=target_index,
                    field="approvals.last_used_date",
                )

            raw_risk_flags = raw_approval.get("risk_flags")
            if raw_risk_flags is None:
                risk_flags: list[str] = []
            elif isinstance(raw_risk_flags, list) and all(
                isinstance(flag, str) for flag in raw_risk_flags
            ):
                risk_flags = list(raw_risk_flags)
            else:
                raise WalletParseError(
                    "Approval 'risk_flags' must be a list of strings",
                    account_index=target_index,
                    field="approvals.risk_flags",
                )

            approvals.append(
                TokenApproval(
                    token_symbol=token_symbol,
                    spender_label=spender_label,
                    spender_tag=spender_tag,
                    is_unlimited=is_unlimited,
                    granted_date=granted_date,
                    last_used_date=last_used_date,
                    risk_flags=risk_flags,
                )
            )

        return TokenApprovalQueryResult(
            account_ref=account_ref,
            currency_id=currency_id,
            approvals=approvals,
        )

    def _find_account_index(self, raw_accounts: list[Any], account_ref: str) -> int:
        for idx in range(len(raw_accounts)):
            if _format_account_ref(idx + 1) == account_ref:
                return idx
        raise WalletParseError(
            f"Unknown account_ref: {account_ref}",
            field="account_ref",
        )

    def _load_wallet_data(self, path: Path) -> tuple[dict[str, Any], list[Any]]:
        try:
            raw_text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise WalletParseError(f"Failed to read wallet file: {exc}") from exc

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise WalletParseError(f"Invalid JSON in wallet file: {exc}") from exc

        if not isinstance(parsed, dict):
            raise WalletParseError("Top-level wallet JSON must be an object")

        data = parsed.get("data")
        if not isinstance(data, dict):
            raise WalletParseError(
                "Missing or non-object 'data' field",
                field="data",
            )

        accounts = data.get("accounts")
        if not isinstance(accounts, list):
            raise WalletParseError(
                "Missing or non-list 'data.accounts' field",
                field="data.accounts",
            )

        return data, accounts

    def _parse_settings(
        self, raw_settings: object, parse_warnings: list[str]
    ) -> tuple[str | None, DevicePosture | None, RiskySettings]:
        if raw_settings is None:
            parse_warnings.append(
                "settings section is missing; device and desktop metadata unavailable"
            )
            return None, None, RiskySettings()

        if not isinstance(raw_settings, dict):
            parse_warnings.append(
                "settings section is not an object; device and desktop metadata unavailable"
            )
            return None, None, RiskySettings()

        desktop_app_version = _optional_str(raw_settings.get("lastUsedVersion"))
        risky_settings = RiskySettings(
            allow_debug_apps=_parse_optional_bool(raw_settings.get("allowDebugApps")),
            allow_experimental_apps=_parse_optional_bool(
                raw_settings.get("allowExperimentalApps")
            ),
            developer_mode=_parse_optional_bool(raw_settings.get("developerMode")),
        )

        raw_device = raw_settings.get("lastSeenDevice")
        if raw_device is None:
            parse_warnings.append(
                "settings.lastSeenDevice is missing; device posture unavailable"
            )
            return desktop_app_version, None, risky_settings

        if not isinstance(raw_device, dict):
            parse_warnings.append(
                "settings.lastSeenDevice is not an object; device posture unavailable"
            )
            return desktop_app_version, None, risky_settings

        device_info = raw_device.get("deviceInfo")
        info_dict: dict[str, Any] = device_info if isinstance(device_info, dict) else {}

        model_id = _optional_str(raw_device.get("modelId")) or "unknown"
        se_version = (
            _optional_str(info_dict.get("seVersion"))
            or _optional_str(info_dict.get("version"))
            or _optional_str(raw_device.get("seVersion"))
        )
        mcu_version = _optional_str(info_dict.get("mcuVersion")) or _optional_str(
            raw_device.get("mcuVersion")
        )
        bootloader_version = _optional_str(
            info_dict.get("bootloaderVersion")
        ) or _optional_str(raw_device.get("bootloaderVersion"))

        raw_dev_fw = info_dict.get("isDevFirmware")
        if raw_dev_fw is None:
            raw_dev_fw = info_dict.get("hasDevFirmware")
        if raw_dev_fw is None:
            raw_dev_fw = raw_device.get("hasDevFirmware")
        if raw_dev_fw is None:
            raw_dev_fw = raw_device.get("isDevFirmware")
        has_dev_firmware = _parse_optional_bool(raw_dev_fw, default=False)

        installed_apps: list[InstalledApp] = []
        raw_apps = raw_device.get("apps")
        if isinstance(raw_apps, list):
            for raw_app in raw_apps:
                if (
                    isinstance(raw_app, dict)
                    and isinstance(raw_app.get("name"), str)
                    and isinstance(raw_app.get("version"), str)
                ):
                    installed_apps.append(
                        InstalledApp(name=raw_app["name"], version=raw_app["version"])
                    )
                else:
                    parse_warnings.append(
                        "Skipped malformed entry in settings.lastSeenDevice.apps"
                    )
        elif raw_apps is not None:
            parse_warnings.append(
                "settings.lastSeenDevice.apps is not a list; treating as empty"
            )

        device = DevicePosture(
            model_id=model_id,
            se_version=se_version,
            mcu_version=mcu_version,
            bootloader_version=bootloader_version,
            has_dev_firmware=has_dev_firmware,
            installed_apps=installed_apps,
        )
        return desktop_app_version, device, risky_settings

    def _extract_account_data(
        self, raw_account: object, *, account_index: int
    ) -> dict[str, Any]:
        if not isinstance(raw_account, dict):
            raise WalletParseError(
                "Account entry must be a JSON object",
                account_index=account_index,
                field="data.accounts",
            )

        account_data = raw_account.get("data")
        if not isinstance(account_data, dict):
            raise WalletParseError(
                "Account entry missing object 'data'",
                account_index=account_index,
                field="data",
            )

        currency_id = account_data.get("currencyId")
        if not isinstance(currency_id, str) or not currency_id:
            raise WalletParseError(
                "Account missing non-empty string 'currencyId'",
                account_index=account_index,
                field="currencyId",
            )

        if "derivationMode" not in account_data or not isinstance(
            account_data["derivationMode"], str
        ):
            raise WalletParseError(
                "Account missing string 'derivationMode'",
                account_index=account_index,
                field="derivationMode",
            )

        operations = account_data.get("operations")
        if not isinstance(operations, list):
            raise WalletParseError(
                "Account missing list 'operations'",
                account_index=account_index,
                field="operations",
            )

        return account_data

    def _resolve_script_type_and_path(
        self, account_data: dict[str, Any], *, account_index: int
    ) -> tuple[ScriptType, str | None, list[str]]:
        currency_id: str = account_data["currencyId"]
        derivation_mode: str = account_data["derivationMode"]
        schema_anomalies: list[str] = []

        raw_path = account_data.get("freshAddressPath")
        if raw_path is not None and not isinstance(raw_path, str):
            raise WalletParseError(
                "Account 'freshAddressPath' must be a string",
                account_index=account_index,
                field="freshAddressPath",
            )

        raw_address = account_data.get("freshAddress")
        if raw_address is not None and not isinstance(raw_address, str):
            raise WalletParseError(
                "Account 'freshAddress' must be a string",
                account_index=account_index,
                field="freshAddress",
            )

        derivation_path_prefix = (
            _extract_derivation_path_prefix(raw_path)
            if isinstance(raw_path, str)
            else None
        )

        if currency_id != "bitcoin":
            return ScriptType.UNKNOWN, derivation_path_prefix, schema_anomalies

        spec = _BTC_DERIVATION_SPECS.get(derivation_mode)
        if spec is None:
            schema_anomalies.append(f"unknown_derivation_mode:{derivation_mode}")
            return ScriptType.UNKNOWN, derivation_path_prefix, schema_anomalies

        script_type, expected_purpose, expected_addr_prefix = spec

        if raw_path is not None:
            segments = _extract_path_segments(raw_path)
            actual_purpose = segments[0] if segments else ""
            if actual_purpose != expected_purpose:
                raise WalletParseError(
                    f"Bitcoin derivationMode {derivation_mode!r} conflicts with "
                    f"freshAddressPath purpose {actual_purpose!r} (expected {expected_purpose!r})",
                    account_index=account_index,
                    field="freshAddressPath",
                )

        if raw_address is not None and not raw_address.lower().startswith(
            expected_addr_prefix
        ):
            raise WalletParseError(
                f"Bitcoin derivationMode {derivation_mode!r} conflicts with "
                f"freshAddress prefix (expected {expected_addr_prefix!r})",
                account_index=account_index,
                field="freshAddress",
            )

        return script_type, derivation_path_prefix, schema_anomalies

    def _parse_operation_extra(
        self, raw_extra: object, *, account_index: int
    ) -> tuple[bool, list[str]]:
        if raw_extra is None:
            return False, []
        if not isinstance(raw_extra, dict):
            raise WalletParseError(
                "Operation 'extra' must be an object",
                account_index=account_index,
                field="operations.extra",
            )
        if not raw_extra:
            return False, []
        return True, sorted(str(key) for key in raw_extra)

    def _parse_account_posture(
        self,
        account_data: dict[str, Any],
        *,
        account_ref: str,
        account_index: int,
    ) -> AccountPosture:
        script_type, derivation_path_prefix, schema_anomalies = (
            self._resolve_script_type_and_path(
                account_data, account_index=account_index
            )
        )

        raw_balance = account_data.get("balance")
        if raw_balance is None:
            has_nonzero_balance = False
            schema_anomalies.append("missing_balance")
        else:
            balance_sat = _parse_int_amount(
                raw_balance, account_index=account_index, field="balance"
            )
            has_nonzero_balance = balance_sat > 0

        raw_creation_date = account_data.get("creationDate")
        if raw_creation_date is not None and not isinstance(raw_creation_date, str):
            raise WalletParseError(
                "Account 'creationDate' must be a string",
                account_index=account_index,
                field="creationDate",
            )

        raw_operations: list[Any] = account_data["operations"]
        recipient_in_counts: Counter[str] = Counter()
        out_operations_count = 0
        has_extra_metadata = False

        for raw_op in raw_operations:
            if not isinstance(raw_op, dict):
                raise WalletParseError(
                    "Operation entry must be a JSON object",
                    account_index=account_index,
                    field="operations",
                )

            raw_op_type = raw_op.get("type")
            if not isinstance(raw_op_type, str):
                raise WalletParseError(
                    "Operation missing string 'type'",
                    account_index=account_index,
                    field="operations.type",
                )

            if raw_op_type == "OUT":
                out_operations_count += 1
            elif raw_op_type == "IN":
                raw_recipients = raw_op.get("recipients")
                if isinstance(raw_recipients, list):
                    unique_recipients = {
                        addr
                        for addr in raw_recipients
                        if isinstance(addr, str) and addr
                    }
                    for addr in unique_recipients:
                        recipient_in_counts[addr] += 1

            op_has_extra, _ = self._parse_operation_extra(
                raw_op.get("extra"), account_index=account_index
            )
            if op_has_extra:
                has_extra_metadata = True

        address_reuse_count = sum(
            1 for count in recipient_in_counts.values() if count > 1
        )

        return AccountPosture(
            account_ref=account_ref,
            currency_id=account_data["currencyId"],
            derivation_mode=account_data["derivationMode"],
            derivation_path_prefix=derivation_path_prefix,
            script_type=script_type,
            has_nonzero_balance=has_nonzero_balance,
            operations_count=len(raw_operations),
            out_operations_count=out_operations_count,
            creation_date=raw_creation_date,
            address_reuse_count=address_reuse_count,
            has_extra_metadata=has_extra_metadata,
            schema_anomalies=schema_anomalies,
        )
