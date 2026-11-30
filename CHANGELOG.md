# Changelog

All notable changes to Vantage are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-11-30

First stable release. Every detector is validated against real collection
data from a purple-team lab, with regression tests.

### Added
- Resource-based constrained delegation (RBCD) detection from the target's
  `AllowedToAct`.
- Shadow-admin detection: non-default principals reaching a tier-0 or
  DC-privileged group directly or through nested groups (incl. DnsAdmins).
- `PASSWD_NOTREQD` account detection.
- Detection of passwords left in account description / notes fields.
- CLI smoke test and multi-version (3.9–3.12) CI.

### Changed
- The domain naming-context root is now treated as tier-0, so DCSync
  (`GetChanges` / `GetChangesAll`) and `WriteDacl` / `GenericAll` over the
  domain object are reported.

### Fixed
- Certipy v5.1.0 output with string "nothing found" values no longer crashes
  the AD CS adapter.
- Domain Controllers detected via the `isdc` property when the Domain
  Controllers group membership is empty (BloodHound CE).
- Default / built-in privileged principals no longer produce false ACL findings.

## [0.1.0] - 2026-11

Initial internal release: AD CS (ESC1–16 via Certipy), Kerberoasting, AS-REP
roasting, unconstrained / constrained delegation, DCSync and dangerous ACLs
over tier-0, SMB signing / SMBv1, confirmed admin, and password-policy with a
spray budget. Read-only, offline, standard library only.
