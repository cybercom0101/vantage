"""Command-line entry point. Standard library argparse only.

  python3 -m vantage report --bloodhound bh.zip --certipy certipy.json \\
      --netexec nxc.log --policy netaccounts.txt -o triage.html

  python3 -m vantage spray --policy netaccounts.txt
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys

from . import __version__
from .adapters import AdapterError
from .adapters import bloodhound, certipy, netexec, policy
from .findings import run_all, spray_budget
from .rank import priority, rank
from .schema import Evidence, Kind


def _load(ev: Evidence, label: str, fn, path: str, errors: list) -> None:
    try:
        ev.merge(fn(path))
        print(f"  [+] {label}: {path}", file=sys.stderr)
    except AdapterError as e:
        errors.append(str(e))
        print(f"  [!] {label}: {e}", file=sys.stderr)
    except OSError as e:
        errors.append(f"{label}: {e}")
        print(f"  [!] {label}: {e}", file=sys.stderr)


def _enrich(ev: Evidence) -> None:
    """Fill Host.is_dc from BloodHound's Domain Controllers membership."""
    dc_names = {p.name.split("@")[0].upper() for p in ev.principals
                if p.kind is Kind.COMPUTER and p.is_dc}
    for h in ev.hosts:
        if h.name and h.name.split(".")[0].upper() in dc_names:
            h.is_dc = True


def _collect(args) -> tuple[Evidence, list]:
    ev, errors = Evidence(), []
    if args.bloodhound:
        _load(ev, "bloodhound", bloodhound.load, args.bloodhound, errors)
    if args.certipy:
        _load(ev, "certipy", certipy.load, args.certipy, errors)
    if args.netexec:
        _load(ev, "netexec", netexec.load, args.netexec, errors)
    if args.policy:
        _load(ev, "policy", policy.load, args.policy, errors)
    _enrich(ev)
    return ev, errors


def _cmd_report(args) -> int:
    if not any([args.bloodhound, args.certipy, args.netexec, args.policy]):
        print("error: supply at least one of --bloodhound/--certipy/--netexec/--policy",
              file=sys.stderr)
        return 2
    ev, errors = _collect(args)
    findings = rank(run_all(ev))

    if args.json:
        payload = {"findings": [dataclasses.asdict(f) | {"priority": priority(f)}
                                for f in findings],
                   "spray_budget": spray_budget(ev)}
        out = json.dumps(payload, indent=2)
        if args.json == "-":
            print(out)
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(out)
            print(f"  [+] wrote {args.json}", file=sys.stderr)

    from .report import render
    html = render(findings, engagement=args.engagement, budget=spray_budget(ev),
                  sources=ev.sources)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(f"  [+] wrote {args.out} ({len(findings)} findings)", file=sys.stderr)
    if errors and not findings:
        print("  [!] no findings and all inputs failed to parse", file=sys.stderr)
        return 1
    return 0


def _cmd_spray(args) -> int:
    ev, _ = Evidence(), None
    ev.merge(policy.load(args.policy))
    b = spray_budget(ev)
    if b is None:
        print("Lockout threshold not found in the policy dump.")
        return 1
    if b.get("unlimited"):
        print("No account lockout (threshold 0): password spraying is effectively unlimited.")
    else:
        w = b.get("window_min")
        print(f"Lockout threshold {b['threshold']}. Safe: {b['attempts_per_window']} "
              f"attempt(s) per account per {('%d min' % w) if w else 'window'} "
              f"(threshold minus margin of 2).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vantage",
        description="Rank internal / AD quick wins from BloodHound, Certipy, "
                    "NetExec and password-policy output into one report.")
    p.add_argument("--version", action="version", version=f"vantage {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("report", help="build the triage report")
    r.add_argument("--bloodhound", help="SharpHound CE .zip, .json, or directory")
    r.add_argument("--certipy", help="Certipy find -json output file")
    r.add_argument("--netexec", help="NetExec SMB text log")
    r.add_argument("--policy", help="net accounts / nxc --pass-pol text")
    r.add_argument("-o", "--out", default="vantage-triage.html", help="output HTML path")
    r.add_argument("--json", help="also write findings JSON (path, or - for stdout)")
    r.add_argument("--engagement", default="Internal assessment", help="label for the report")
    r.set_defaults(func=_cmd_report)

    s = sub.add_parser("spray", help="print the safe password-spray budget")
    s.add_argument("--policy", required=True, help="net accounts / nxc --pass-pol text")
    s.set_defaults(func=_cmd_spray)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except AdapterError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
