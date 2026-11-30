"""NetExec (nxc) SMB text-log adapter.

Parses the console/log output of `nxc smb ...`. Two line shapes matter:

  host banner:
    SMB  10.0.0.10  445  DC01  [*] Windows Server 2019 ... (name:DC01)
         (domain:corp.local) (signing:True) (SMBv1:False)
  successful auth (optionally admin):
    SMB  10.0.0.21  445  WS01  [+] corp.local\\jdoe:Passw0rd (Pwn3d!)

Failures ([-]) are ignored. The banner's (signing:...) and (SMBv1:...) are the
reliable signals this adapter reports; `is_dc` is left unset here and filled in
later by cross-referencing BloodHound's Domain Controllers membership.
"""
from __future__ import annotations

import re

from . import AdapterError
from ..schema import Evidence, Host, SourceMeta, WinCredential

_BANNER = re.compile(
    r"^SMB\s+(?P<ip>[0-9a-fA-F:.]+)\s+\d+\s+(?P<host>\S+)\s+\[\*\]\s*(?P<rest>.*)$")
_AUTH = re.compile(
    r"^SMB\s+(?P<ip>[0-9a-fA-F:.]+)\s+\d+\s+(?P<host>\S+)\s+\[\+\]\s+(?P<cred>\S+)")
_SIGNING = re.compile(r"\(signing:(True|False)\)", re.I)
_SMBV1 = re.compile(r"\(SMBv1:(True|False)\)", re.I)
_DOMAIN = re.compile(r"\(domain:([^)]*)\)", re.I)
_NAME = re.compile(r"\(name:([^)]*)\)", re.I)


def load(path: str) -> Evidence:
    ev = Evidence()
    by_ip: dict[str, Host] = {}
    matched = 0

    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()

    if not any(ln.lstrip().startswith("SMB") for ln in lines):
        raise AdapterError(
            f"{path}: no 'SMB' protocol lines found. Save NetExec output with "
            f"`nxc smb ... | tee run.log` (plain text, not the nxcdb).")

    for ln in lines:
        ln = ln.rstrip("\n")
        m = _BANNER.match(ln.strip())
        if m:
            matched += 1
            rest = m.group("rest")
            sig = _SIGNING.search(rest)
            v1 = _SMBV1.search(rest)
            dom = _DOMAIN.search(rest)
            nm = _NAME.search(rest)
            os_str = rest.split("(name:")[0].strip() or None
            h = Host(
                ip=m.group("ip"),
                name=(nm.group(1) if nm else m.group("host")),
                domain=dom.group(1) if dom else None,
                os=os_str,
                signing=(sig.group(1).lower() == "true") if sig else None,
                smbv1=(v1.group(1).lower() == "true") if v1 else None,
            )
            by_ip[h.ip] = h
            continue

        a = _AUTH.match(ln.strip())
        if a:
            matched += 1
            cred = a.group("cred")
            principal = cred.split(":", 1)[0] if ":" in cred else cred
            ev.credentials.append(WinCredential(
                principal=principal,
                host=a.group("host") or a.group("ip"),
                admin="(Pwn3d!)" in ln or "Pwn3d!" in ln,
            ))

    ev.hosts = list(by_ip.values())
    if matched == 0:
        raise AdapterError(
            f"{path}: found 'SMB' lines but none matched the expected nxc format.")
    ev.sources.append(SourceMeta("netexec", path,
                                 f"hosts={len(ev.hosts)} creds={len(ev.credentials)}"))
    return ev
