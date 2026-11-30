"""BloodHound Community Edition (SharpHound CE) JSON adapter.

Accepts a SharpHound .zip, a single collection .json file, or a directory of
them. Targets the CE collection format: each file is
    {"data": [ ... ], "meta": {"type": "users", "version": >=4, "count": N}}

Legacy BloodHound (pre-CE, meta.version < 4 or no meta/data wrapper) is
refused rather than mis-parsed.
"""
from __future__ import annotations

import json
import os
import zipfile
from typing import Any, Iterator

from . import AdapterError
from ..schema import Ace, Evidence, Kind, Principal, SourceMeta

# Well-known RIDs whose objects are Tier-Zero / high value regardless of tags.
_HIGH_VALUE_RIDS = {"512", "516", "518", "519", "520", "544", "548", "549", "551"}
_DC_GROUP_RID = "516"
_INTERESTING_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns",
    "AllExtendedRights", "ForceChangePassword", "AddKeyCredentialLink",
    "AddMember", "AddSelf", "WriteSPN", "ReadGMSAPassword", "ReadLAPSPassword",
    "DCSync", "GetChanges", "GetChangesAll", "AllowedToAct",
}
_TYPE_TO_KIND = {"users": Kind.USER, "computers": Kind.COMPUTER, "groups": Kind.GROUP}


def _as_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        if v.lower() in ("true", "1", "yes"):
            return True
        if v.lower() in ("false", "0", "no"):
            return False
    return None


def _rid(sid: str | None) -> str | None:
    if sid and "-" in sid:
        return sid.rsplit("-", 1)[-1]
    return None


def _iter_files(path: str) -> Iterator[tuple[str, dict]]:
    """Yield (filename, parsed_json) for each BloodHound json in path."""
    if os.path.isdir(path):
        found = False
        for fn in sorted(os.listdir(path)):
            if fn.lower().endswith(".json"):
                found = True
                with open(os.path.join(path, fn), encoding="utf-8") as fh:
                    yield fn, json.load(fh)
        if not found:
            raise AdapterError(f"No .json files found in directory: {path}")
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = [n for n in zf.namelist() if n.lower().endswith(".json")]
            if not names:
                raise AdapterError(f"Zip has no .json members: {path}")
            for n in names:
                with zf.open(n) as fh:
                    yield n, json.loads(fh.read().decode("utf-8"))
    elif path.lower().endswith(".json"):
        with open(path, encoding="utf-8") as fh:
            yield os.path.basename(path), json.load(fh)
    else:
        raise AdapterError(
            f"Not a BloodHound .zip, .json, or directory of .json: {path}")


def _check_ce(fn: str, doc: dict) -> None:
    if not isinstance(doc, dict) or "data" not in doc or "meta" not in doc:
        raise AdapterError(
            f"{fn}: not BloodHound CE format (no 'data'/'meta'). Legacy "
            f"BloodHound exports are not supported; re-collect with SharpHound CE.")
    ver = doc["meta"].get("version")
    if isinstance(ver, int) and ver < 4:
        raise AdapterError(
            f"{fn}: BloodHound meta.version {ver} is pre-CE and not supported. "
            f"Re-collect with SharpHound CE (version 5+).")


def load(path: str) -> Evidence:
    ev = Evidence()
    sid_index: dict[str, tuple[str, Kind | None]] = {}
    dc_member_sids: set[str] = set()
    pending_aces: list[tuple[str, Kind, bool | None, list[dict]]] = []
    versions: set[Any] = set()

    for fn, doc in _iter_files(path):
        _check_ce(fn, doc)
        meta = doc["meta"]
        versions.add(meta.get("version"))
        otype = (meta.get("type") or "").lower()
        kind = _TYPE_TO_KIND.get(otype)

        for obj in doc["data"] or []:
            props = {k.lower(): v for k, v in (obj.get("Properties") or {}).items()}
            sid = obj.get("ObjectIdentifier")
            name = props.get("name") or props.get("distinguishedname") or sid or "?"
            high_value = _as_bool(props.get("highvalue"))
            if high_value is None and _rid(sid) in _HIGH_VALUE_RIDS:
                high_value = True
            # The domain naming-context root is tier-0: control of it (DCSync,
            # WriteDacl, GenericAll) is a domain-takeover path.
            if otype == "domains":
                high_value = True
            if sid:
                sid_index[sid] = (name, kind)

            # Domain Controllers group -> its members are DCs.
            if otype == "groups" and _rid(sid) == _DC_GROUP_RID:
                for m in obj.get("Members") or []:
                    if m.get("ObjectIdentifier"):
                        dc_member_sids.add(m["ObjectIdentifier"])

            if kind in (Kind.USER, Kind.COMPUTER, Kind.GROUP):
                spns = props.get("serviceprincipalnames") or []
                if not isinstance(spns, list):
                    spns = [spns]
                ccd = props.get("allowedtodelegate") or []
                if not isinstance(ccd, list):
                    ccd = [ccd]
                ev.principals.append(Principal(
                    name=name, kind=kind, sid=sid,
                    domain=props.get("domain"),
                    enabled=_as_bool(props.get("enabled")),
                    admin_count=_as_bool(props.get("admincount")),
                    high_value=high_value,
                    has_spn=_as_bool(props.get("hasspn")),
                    spns=[str(s) for s in spns],
                    dont_req_preauth=_as_bool(props.get("dontreqpreauth")),
                    unconstrained_delegation=_as_bool(props.get("unconstraineddelegation")),
                    constrained_delegation_targets=[str(s) for s in ccd],
                    pwd_last_set=_coerce_int(props.get("pwdlastset")),
                    operating_system=props.get("operatingsystem"),
                    is_dc=_as_bool(props.get("isdc")),
                    passwd_notreqd=_as_bool(props.get("passwordnotreqd")),
                    description=props.get("description"),
                ))

            # Record group membership (direct) for transitive privilege checks.
            if otype == "groups" and sid:
                ev.group_members[sid] = [
                    m["ObjectIdentifier"] for m in (obj.get("Members") or [])
                    if m.get("ObjectIdentifier")
                ]

            aces = list(obj.get("Aces") or [])
            # Resource-based constrained delegation: SharpHound records it as the
            # target computer's AllowedToAct list, not an ACE. Normalise each entry
            # into a synthetic ACE so the RBCD detector can reason over it.
            for e in obj.get("AllowedToAct") or []:
                psid = e.get("ObjectIdentifier")
                if psid:
                    aces.append({"RightName": "AllowedToAct", "PrincipalSID": psid,
                                 "PrincipalType": e.get("ObjectType")})
            if aces:
                pending_aces.append((name, kind or Kind.GROUP, high_value, aces))

        ev.sources.append(SourceMeta("bloodhound", f"{path}:{fn}",
                                     f"type={otype} count={meta.get('count')}"))

    # Second pass: resolve ACE principal SIDs to names now the index is complete.
    for tname, tkind, thv, aces in pending_aces:
        for ace in aces:
            right = ace.get("RightName") or ace.get("rightname")
            if right not in _INTERESTING_RIGHTS:
                continue
            psid = ace.get("PrincipalSID") or ace.get("principalSID")
            pname, pkind = sid_index.get(psid, (psid or "?", None))
            ptype = ace.get("PrincipalType")
            if pkind is None and isinstance(ptype, str):
                pkind = _TYPE_TO_KIND.get(ptype.lower() + "s")
            ev.aces.append(Ace(
                target_name=tname, target_kind=tkind, target_high_value=thv,
                principal_name=pname, principal_kind=pkind, right=right))

    # Mark computers that are Domain Controllers.
    for p in ev.principals:
        if p.kind is Kind.COMPUTER and p.sid in dc_member_sids:
            p.is_dc = True

    if not ev.principals:
        raise AdapterError(
            f"Parsed {path} but found no users/computers/groups. "
            f"Check this is a SharpHound CE collection.")
    return ev


def _coerce_int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
