# Vantage

[![CI](https://github.com/cybercom0101/vantage/actions/workflows/ci.yml/badge.svg)](https://github.com/cybercom0101/vantage/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#install-optional)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Internal / Active Directory **quick-wins triage**. Point it at the output of the
tools you already run on an internal engagement and it ranks the fastest paths
to impact into a single report, with an attack note, a fix, and the UAE control
each finding breaks.

It is **read-only and offline**: it parses files you already collected and never
touches a live target. Standard library only, so it runs anywhere Python 3.9+ is
installed, no `pip install`.

```
python3 -m vantage report \
    --bloodhound loot/bloodhound.zip \
    --certipy    loot/certipy.json \
    --netexec    loot/nxc-smb.log \
    --policy     loot/net-accounts.txt \
    --engagement "ACME internal" \
    -o acme-triage.html
```

Open `acme-triage.html` in a browser, or print it to PDF for the report. Every
input is optional; supply what you have.

![example](docs/report.png)

## What it ingests

| Source | What to give it | How to produce it |
|---|---|---|
| **BloodHound CE** | SharpHound `.zip`, a `.json`, or a folder of them | SharpHound Community Edition collection |
| **Certipy** | the `find` JSON file | `certipy find -vulnerable -json -o certipy.json` |
| **NetExec** | the SMB console log (plain text) | `nxc smb targets -u u -p p ... \| tee nxc-smb.log` |
| **Password policy** | `net accounts` or nxc `--pass-pol` text | `net accounts` on a domain host, or `nxc smb dc -u u -p p --pass-pol` |

Only **BloodHound Community Edition** collections are supported (the `data`/`meta`
JSON format, version 5+). Legacy BloodHound exports are refused with a clear
message rather than mis-parsed.

## What it finds

Derived strictly from the fields present in the input, never guessed:

- **AD CS**: ESC1–ESC16 flagged by Certipy, each with its specific attack note and fix.
- **Kerberos**: Kerberoastable accounts (privileged ones ranked higher), AS-REP roastable accounts.
- **Delegation**: unconstrained delegation on non-DC hosts, constrained delegation, and resource-based constrained delegation (RBCD / `AllowedToAct` host takeover).
- **ACL abuse**: DCSync rights (including over the domain root) and dangerous control (GenericAll, WriteDacl, WriteOwner, ForceChangePassword, AddKeyCredentialLink, …) held by non-tier-0 principals over high-value objects.
- **Privileged access**: shadow admins reaching a tier-0 or DC-privileged group directly or through nested groups (incl. DnsAdmins).
- **Network**: SMB signing not required (relay), SMBv1 enabled; DCs flagged specially.
- **Access**: credentials NetExec already confirmed as local admin (`Pwn3d!`).
- **Credentials**: weak domain password policy (plus a safe **password-spray budget** from the lockout policy), accounts flagged PASSWD_NOTREQD, and passwords left in account description/notes fields.

Each finding carries a MITRE ATT&CK technique and control references for **UAE IA,
CBUAE and DFSA**, matching the companion
[UAE compliance crosswalk](https://github.com/cybercom0101/uae-compliance-crosswalk).

## Ranking

`priority = impact x effort_weight + breadth_bonus`, sorted high to low and fully
deterministic. **Quick wins** (high impact, low effort) are pulled to the top of
the report so you know what to chase first.

## Other commands

```
python3 -m vantage spray --policy net-accounts.txt   # just the safe spray budget
python3 -m vantage report ... --json findings.json   # machine-readable output
```

## Install (optional)

It runs straight from the folder with `python3 -m vantage`. To put it on PATH:

```
pipx install .      # or: pip install --user .
vantage report --bloodhound ...
```

## Design and limits

- **Read-only.** No network, no live queries, no writes to any target.
- It reports only what the input supports. If BloodHound has no ACL data, there
  are no ACL findings; it does not infer them.
- NetExec DC detection comes from cross-referencing BloodHound's Domain
  Controllers group, not from the log alone.
- Findings are a **starting point for manual validation**, not proof. Confirm each
  before putting it in a client report.
- The sample files under `samples/` are synthetic and safe to share. Run the test
  suite with `python3 -m pytest`.

## License

MIT. See `LICENSE`.

Built by Mohammed Fahad, offensive security consultant in Dubai.
