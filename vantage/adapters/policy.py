"""Domain password-policy adapter.

Accepts the plain text of either:
  * Windows `net accounts`, or
  * NetExec `nxc smb <t> -u u -p p --pass-pol`.

Label-based, case-insensitive parsing. "Never" / "None" / "not set" for the
lockout threshold is read as 0 (no lockout).
"""
from __future__ import annotations

import re

from . import AdapterError
from ..schema import Evidence, PasswordPolicy, SourceMeta


def _int_or_zero(token: str) -> int | None:
    t = token.strip().lower()
    if t in ("never", "none", "not set", "unlimited", "0", "disabled"):
        return 0
    m = re.search(r"-?\d+", t)
    return int(m.group()) if m else None


def _grab(text: str, *patterns: str) -> str | None:
    for p in patterns:
        m = re.search(p, text, re.I)
        if m:
            return m.group(1).strip()
    return None


def load(path: str) -> Evidence:
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()

    low = text.lower()
    if not any(k in low for k in ("password", "lockout")):
        raise AdapterError(
            f"{path}: does not look like a password policy dump "
            f"(no 'password'/'lockout'). Use `net accounts` or nxc --pass-pol output.")

    pol = PasswordPolicy()

    ml = _grab(text, r"Minimum password length[:\s]+(\S+)")
    if ml is not None:
        pol.min_length = _int_or_zero(ml)

    hist = _grab(text, r"(?:Length of password history maintained|Password history length)[:\s]+(\S+)")
    if hist is not None:
        pol.history_length = _int_or_zero(hist)

    maxage = _grab(text, r"Maximum password age[:\s]+(\S+)")
    if maxage is not None:
        pol.max_age_days = _int_or_zero(maxage)

    thr = _grab(text,
                r"(?:Lockout threshold|Account Lockout Threshold)[:\s]+(\S+)")
    if thr is not None:
        pol.lockout_threshold = _int_or_zero(thr)

    win = _grab(text,
                r"(?:Lockout observation window(?:\s*\(minutes\))?|Reset Account Lockout Counter)[:\s]+(\S+)")
    if win is not None:
        pol.lockout_window_min = _int_or_zero(win)

    dur = _grab(text,
                r"(?:Lockout duration(?:\s*\(minutes\))?|Locked Account Duration|Account Lockout Duration)[:\s]+(\S+)")
    if dur is not None:
        pol.lockout_duration_min = _int_or_zero(dur)

    flags = _grab(text, r"Password Complexity Flags[:\s]+(\S+)")
    if flags is not None:
        pol.complexity = flags.strip().endswith("1")

    ev = Evidence(policy=pol)
    ev.sources.append(SourceMeta("policy", path, "password policy"))
    return ev
