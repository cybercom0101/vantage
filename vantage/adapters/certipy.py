"""Certipy `find -json` adapter (Certipy 4.x / 5.x output).

Reads the JSON object Certipy writes, with top-level keys
"Certificate Templates" and/or "Certificate Authorities", each a dict keyed
by index. A template or CA is only emitted if Certipy flagged it with a
vulnerabilities block (an ESC). Clean templates are ignored.
"""
from __future__ import annotations

import json
from typing import Any

from . import AdapterError
from ..schema import CertTemplate, Evidence, SourceMeta


def _as_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes", "enabled")
    return None


def _find_vulns(entry: dict) -> dict[str, str]:
    """Return the ESC->description mapping under whatever the vulns key is called."""
    for key, val in entry.items():
        if "vulnerabilit" in key.lower() and isinstance(val, dict):
            return {str(k): str(v) for k, v in val.items()}
    return {}


def load(path: str) -> Evidence:
    with open(path, encoding="utf-8") as fh:
        try:
            doc = json.load(fh)
        except json.JSONDecodeError as e:
            raise AdapterError(f"{path}: not valid JSON ({e}).") from e

    if not isinstance(doc, dict) or not (
            "Certificate Templates" in doc or "Certificate Authorities" in doc):
        raise AdapterError(
            f"{path}: not a Certipy find JSON (missing 'Certificate Templates' / "
            f"'Certificate Authorities'). Run: certipy find -vulnerable -json")

    ev = Evidence()

    # When Certipy finds nothing, these are strings like "[!] Could not find any
    # CAs" instead of dicts. Treat any non-dict as "no entries".
    def _entries(value):
        return value.values() if isinstance(value, dict) else []

    for entry in _entries(doc.get("Certificate Templates")):
        if not isinstance(entry, dict):
            continue
        vulns = _find_vulns(entry)
        if not vulns:
            continue
        cas = entry.get("Certificate Authorities")
        ca = cas[0] if isinstance(cas, list) and cas else (cas if isinstance(cas, str) else None)
        ev.templates.append(CertTemplate(
            name=str(entry.get("Template Name") or entry.get("Name") or "?"),
            ca=ca,
            enabled=_as_bool(entry.get("Enabled")),
            vulnerabilities=vulns,
        ))

    for entry in _entries(doc.get("Certificate Authorities")):
        if not isinstance(entry, dict):
            continue
        vulns = _find_vulns(entry)
        if not vulns:
            continue
        ev.templates.append(CertTemplate(
            name=str(entry.get("CA Name") or entry.get("Name") or "?") + " (CA)",
            ca=str(entry.get("CA Name") or ""),
            enabled=True,
            vulnerabilities=vulns,
        ))

    ev.sources.append(SourceMeta("certipy", path,
                                 f"vulnerable templates/CAs: {len(ev.templates)}"))
    return ev
