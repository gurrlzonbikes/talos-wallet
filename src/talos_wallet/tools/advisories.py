"""Pure, framework-free synthetic threat-intelligence and release-note tools."""

import json
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

from talos_wallet.models import (
    AdvisoryLookupResult,
    AdvisoryQuery,
    AdvisoryRecord,
    ReleaseNoteEntry,
    ReleaseNotesQuery,
    ReleaseNotesResult,
)

__all__ = [
    "get_release_notes",
    "lookup_advisories",
]


_COMPONENT_ALIASES: dict[str, str] = {
    "desktop": "DesktopApp",
    "desktop_app": "DesktopApp",
    "desktop-app": "DesktopApp",
    "desktopapp": "DesktopApp",
    "nanox": "nanoX-SE",
    "nano_x": "nanoX-SE",
    "nano-x": "nanoX-SE",
    "nanox-se": "nanoX-SE",
    "nano x": "nanoX-SE",
    "btc": "Bitcoin",
    "bitcoin": "Bitcoin",
    "eth": "EVM-DeFi",
    "ethereum": "EVM-DeFi",
    "evm": "EVM-DeFi",
    "evm-defi": "EVM-DeFi",
}


def _normalize_component(raw: str) -> str:
    cleaned = raw.strip()
    return _COMPONENT_ALIASES.get(cleaned.casefold(), cleaned)


def _load_json_list(path: Path, *, root_key: str) -> list[Any]:
    raw_text = path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if isinstance(parsed, dict) and isinstance(parsed.get(root_key), list):
        return parsed[root_key]
    if isinstance(parsed, list):
        return parsed
    raise ValueError(
        f"Expected JSON object with list field '{root_key}' or top-level list in {path.name}"
    )


def _parse_version(raw_version: str, *, field_name: str) -> Version:
    try:
        return Version(raw_version.strip())
    except InvalidVersion as exc:
        raise ValueError(f"Invalid {field_name}: {raw_version!r}") from exc


def lookup_advisories(
    advisories_path: str | Path,
    query: AdvisoryQuery,
) -> AdvisoryLookupResult:
    """Filter synthetic security advisories and compute deterministic semver exposure."""
    installed_ver: Version | None = (
        _parse_version(query.installed_version, field_name="installed_version")
        if query.installed_version is not None
        else None
    )

    raw_items = _load_json_list(Path(advisories_path), root_key="advisories")

    component_filter = (
        _normalize_component(query.component).casefold()
        if query.component is not None
        else None
    )
    currency_filter = (
        query.currency_id.strip().casefold() if query.currency_id is not None else None
    )
    spender_filter = (
        query.spender_tag.strip().casefold() if query.spender_tag is not None else None
    )

    matched: list[AdvisoryRecord] = []
    for raw_item in raw_items:
        record = AdvisoryRecord.model_validate(raw_item)

        if (
            component_filter is not None
            and record.component.casefold() != component_filter
        ):
            continue
        if currency_filter is not None and currency_filter not in {
            cid.casefold() for cid in record.currency_ids
        }:
            continue
        if (
            query.failure_class is not None
            and record.failure_class != query.failure_class
        ):
            continue
        if spender_filter is not None and spender_filter not in {
            tag.casefold() for tag in record.affected_spender_tags
        }:
            continue

        version_affected: bool | None = None
        if installed_ver is not None and record.affected_below_version is not None:
            threshold_ver = _parse_version(
                record.affected_below_version,
                field_name="affected_below_version",
            )
            version_affected = installed_ver < threshold_ver

        matched.append(record.model_copy(update={"version_affected": version_affected}))

    return AdvisoryLookupResult(
        matched_count=len(matched),
        advisories=matched,
    )


def get_release_notes(
    release_notes_path: str | Path,
    query: ReleaseNotesQuery,
) -> ReleaseNotesResult:
    """Retrieve synthetic unstructured release notes for a component and optional version filter."""
    since_ver: Version | None = (
        _parse_version(query.since_version, field_name="since_version")
        if query.since_version is not None
        else None
    )
    raw_items = _load_json_list(Path(release_notes_path), root_key="release_notes")

    normalized_component = _normalize_component(query.component)
    component_filter = normalized_component.casefold()
    version_filter = (
        query.version.strip().casefold() if query.version is not None else None
    )

    if since_ver is not None:
        newer_entries: list[tuple[Version, ReleaseNoteEntry]] = []
        for raw_item in raw_items:
            entry = ReleaseNoteEntry.model_validate(raw_item)
            if entry.component.casefold() != component_filter:
                continue
            entry_ver = _parse_version(entry.version, field_name="version")
            if entry_ver > since_ver:
                newer_entries.append((entry_ver, entry))
        newer_entries.sort(key=lambda item: item[0], reverse=True)
        entries = [entry for _, entry in newer_entries]
    else:
        entries = []
        for raw_item in raw_items:
            entry = ReleaseNoteEntry.model_validate(raw_item)
            if entry.component.casefold() != component_filter:
                continue
            if (
                version_filter is not None
                and entry.version.casefold() != version_filter
            ):
                continue
            entries.append(entry)

    return ReleaseNotesResult(
        component=normalized_component,
        entries=entries,
    )
