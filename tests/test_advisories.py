"""High-signal tests for threat advisories, release notes, and EVM token approvals."""

import copy
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from talos_wallet.models import (
    AdvisoryQuery,
    FailureClass,
    ReleaseNotesQuery,
)
from talos_wallet.parsers import WalletParseError
from talos_wallet.tools import (
    get_release_notes,
    inspect_token_approvals,
    lookup_advisories,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
WALLET_FIXTURE = FIXTURES_DIR / "synthetic_app.json"
ADVISORIES_FIXTURE = FIXTURES_DIR / "synthetic_advisories.json"
RELEASE_NOTES_FIXTURE = FIXTURES_DIR / "synthetic_release_notes.json"


@pytest.mark.parametrize(
    ("installed_version", "expected_affected"),
    [
        ("2.10.0", False),
        ("2.2.1", True),
        ("2.6.0", False),
    ],
)
def test_lookup_advisories_deterministic_semver_boundaries(
    installed_version: str,
    expected_affected: bool,
) -> None:
    result = lookup_advisories(
        ADVISORIES_FIXTURE,
        AdvisoryQuery(component="Bitcoin", installed_version=installed_version),
    )
    assert result.matched_count == 1
    adv = result.advisories[0]
    assert adv.advisory_id == "SYNTH-ADV-001"
    assert adv.affected_below_version == "2.6.0"
    assert adv.version_affected is expected_affected

    with pytest.raises(ValueError, match="installed_version"):
        lookup_advisories(
            ADVISORIES_FIXTURE,
            AdvisoryQuery(component="Bitcoin", installed_version="not-a-semver"),
        )


def test_lookup_advisories_multi_class_filters_and_false_alarm() -> None:
    expected_by_class = {
        FailureClass.CRYPTO_NONCE_KEYGEN: "SYNTH-ADV-001",
        FailureClass.DEFI_APPROVALS: "SYNTH-ADV-002",
        FailureClass.FIRMWARE_APP_PARSING: "SYNTH-ADV-003",
        FailureClass.STRUCTURAL_HYGIENE: "SYNTH-ADV-004",
        FailureClass.SUPPLY_CHAIN: "SYNTH-ADV-005",
    }
    for failure_class, expected_id in expected_by_class.items():
        res = lookup_advisories(
            ADVISORIES_FIXTURE, AdvisoryQuery(failure_class=failure_class)
        )
        assert [a.advisory_id for a in res.advisories] == [expected_id]

    eth_res = lookup_advisories(
        ADVISORIES_FIXTURE, AdvisoryQuery(currency_id="ETHEREUM")
    )
    assert [a.advisory_id for a in eth_res.advisories] == [
        "SYNTH-ADV-002",
        "SYNTH-ADV-003",
        "SYNTH-ADV-005",
    ]

    spender_res = lookup_advisories(
        ADVISORIES_FIXTURE, AdvisoryQuery(spender_tag="SYNTHSWAP_ROUTER_V2")
    )
    assert spender_res.matched_count == 1
    assert spender_res.advisories[0].advisory_id == "SYNTH-ADV-002"
    assert spender_res.advisories[0].version_affected is None

    # DesktopApp 2.89.0 vs affected_below_version 2.85.0 -> clean false-alarm case.
    desktop_res = lookup_advisories(
        ADVISORIES_FIXTURE,
        AdvisoryQuery(component="desktop", installed_version="2.89.0"),
    )
    assert desktop_res.matched_count == 1
    assert desktop_res.advisories[0].advisory_id == "SYNTH-ADV-005"
    assert desktop_res.advisories[0].version_affected is False

    # Alias normalization: "nanoX" maps to canonical "nanoX-SE".
    nanox_res = lookup_advisories(
        ADVISORIES_FIXTURE,
        AdvisoryQuery(component="nanoX", installed_version="2.8.0"),
    )
    assert nanox_res.matched_count == 1
    assert nanox_res.advisories[0].advisory_id == "SYNTH-ADV-003"
    assert nanox_res.advisories[0].version_affected is True


def test_get_release_notes_silent_patch_since_version_and_validation() -> None:
    btc_patch = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="bitcoin", version="2.6.0"),
    )
    assert len(btc_patch.entries) == 1
    note = btc_patch.entries[0]
    assert (note.component, note.version) == ("Bitcoin", "2.6.0")
    assert "BIP-340" in note.notes
    assert "CVE" not in note.notes

    btc_all = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="Bitcoin"),
    )
    assert [entry.version for entry in btc_all.entries] == ["2.2.1", "2.6.0"]

    # Deterministic since_version excludes installed version and sorts newest first.
    btc_since_installed = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="Bitcoin", since_version="2.2.1"),
    )
    assert [entry.version for entry in btc_since_installed.entries] == ["2.6.0"]

    btc_since_older = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="Bitcoin", since_version="2.0.0"),
    )
    assert [entry.version for entry in btc_since_older.entries] == ["2.6.0", "2.2.1"]

    btc_since_latest = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="Bitcoin", since_version="2.6.0"),
    )
    assert btc_since_latest.entries == []

    # Alias normalization also applies to get_release_notes.
    nanox_since = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="nanoX", since_version="2.8.0"),
    )
    assert nanox_since.component == "nanoX-SE"
    assert [entry.version for entry in nanox_since.entries] == ["2.9.0"]

    missing = get_release_notes(
        RELEASE_NOTES_FIXTURE,
        ReleaseNotesQuery(component="NonExistentComponent"),
    )
    assert missing.entries == []

    with pytest.raises(ValueError, match="since_version"):
        get_release_notes(
            RELEASE_NOTES_FIXTURE,
            ReleaseNotesQuery(component="Bitcoin", since_version="not-a-semver"),
        )

    with pytest.raises(ValidationError, match="since_version"):
        ReleaseNotesQuery(component="Bitcoin", version="2.6.0", since_version="2.2.1")


def test_inspect_token_approvals_redaction_empty_and_fail_fast(tmp_path: Path) -> None:
    evm_result = inspect_token_approvals(WALLET_FIXTURE, "acct_004")
    assert (evm_result.account_ref, evm_result.currency_id) == ("acct_004", "ethereum")
    assert [
        (a.token_symbol, a.spender_tag, a.is_unlimited, a.risk_flags)
        for a in evm_result.approvals
    ] == [
        (
            "USDC",
            "synthswap_router_v2",
            True,
            ["unlimited_allowance", "stale_over_1y"],
        ),
        ("DAI", "synthlend_vault", False, []),
    ]

    serialized = evm_result.model_dump_json()
    for forbidden in (
        "0xSyntheticAccount000000000000000000000004",
        "0xSyntheticUsdcContract0000000000000000001",
        "0xSyntheticSynthSwapRouter0000000000000001",
        "0xSyntheticDaiContract00000000000000000002",
        "0xSyntheticSynthLendVault00000000000000002",
    ):
        assert forbidden not in serialized

    btc_result = inspect_token_approvals(WALLET_FIXTURE, "acct_001")
    assert (btc_result.account_ref, btc_result.currency_id, btc_result.approvals) == (
        "acct_001",
        "bitcoin",
        [],
    )

    with pytest.raises(WalletParseError) as exc_info:
        inspect_token_approvals(WALLET_FIXTURE, "acct_999")
    assert exc_info.value.field == "account_ref"

    # Malformed approvals list triggers fail-fast WalletParseError.
    corrupt = copy.deepcopy(json.loads(WALLET_FIXTURE.read_text(encoding="utf-8")))
    corrupt["data"]["accounts"][3]["data"]["approvals"] = "not-a-list"
    corrupt_path = tmp_path / "bad_approvals.json"
    corrupt_path.write_text(json.dumps(corrupt), encoding="utf-8")
    with pytest.raises(WalletParseError) as bad_exc:
        inspect_token_approvals(corrupt_path, "acct_004")
    assert (bad_exc.value.account_index, bad_exc.value.field) == (3, "approvals")
