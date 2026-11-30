"""End-to-end and unit tests. Run: python3 -m pytest  (from repo root)."""
from __future__ import annotations

import json
import pathlib

import pytest

from vantage.adapters import AdapterError, bloodhound, certipy, netexec, policy
from vantage.cli import _enrich
from vantage.findings import run_all, spray_budget
from vantage.rank import rank
from vantage.report import render
from vantage.schema import Evidence, Kind

SAMPLES = pathlib.Path(__file__).resolve().parent.parent / "samples"


def _full_evidence() -> Evidence:
    ev = Evidence()
    ev.merge(bloodhound.load(str(SAMPLES / "bloodhound")))
    ev.merge(certipy.load(str(SAMPLES / "certipy.json")))
    ev.merge(netexec.load(str(SAMPLES / "netexec.log")))
    ev.merge(policy.load(str(SAMPLES / "netaccounts.txt")))
    _enrich(ev)
    return ev


# --- adapters -----------------------------------------------------------------
def test_bloodhound_parses_and_marks_dc():
    ev = bloodhound.load(str(SAMPLES / "bloodhound"))
    comps = {p.name: p for p in ev.principals if p.kind is Kind.COMPUTER}
    assert comps["DC01.CORP.LOCAL"].is_dc is True
    assert comps["WS01.CORP.LOCAL"].is_dc is not True
    rights = {(a.principal_name, a.right, a.target_name) for a in ev.aces}
    assert ("HELPDESK@CORP.LOCAL", "GenericAll", "DOMAIN ADMINS@CORP.LOCAL") in rights
    assert ("BACKUP@CORP.LOCAL", "GetChangesAll", "CORP.LOCAL") in rights


def test_bloodhound_refuses_legacy(tmp_path):
    f = tmp_path / "legacy.json"
    f.write_text(json.dumps({"users": [{"Name": "x"}]}))
    with pytest.raises(AdapterError):
        bloodhound.load(str(f))


def test_certipy_parses_only_vulnerable():
    ev = certipy.load(str(SAMPLES / "certipy.json"))
    names = {t.name for t in ev.templates}
    assert "CorpUser" in names and "WebServerDup" in names
    assert "CleanTemplate" not in names           # clean template ignored
    escs = {e for t in ev.templates for e in t.vulnerabilities}
    assert {"ESC1", "ESC4", "ESC8"} <= escs


def test_certipy_refuses_non_certipy(tmp_path):
    f = tmp_path / "x.json"
    f.write_text(json.dumps({"something": "else"}))
    with pytest.raises(AdapterError):
        certipy.load(str(f))


def test_netexec_parses_hosts_and_admin():
    ev = netexec.load(str(SAMPLES / "netexec.log"))
    by = {h.name: h for h in ev.hosts}
    assert by["DC01"].signing is True and by["WS01"].signing is False
    assert by["WS02"].smbv1 is True
    admins = {c.principal for c in ev.credentials if c.admin}
    assert "corp.local\\svc-sql" in admins
    assert all(not (c.admin and c.principal == "corp.local\\jdoe") for c in ev.credentials)


def test_policy_parses_no_lockout():
    ev = policy.load(str(SAMPLES / "netaccounts.txt"))
    assert ev.policy.lockout_threshold == 0
    assert ev.policy.min_length == 7


def test_netexec_refuses_garbage(tmp_path):
    f = tmp_path / "x.log"
    f.write_text("nothing to see here\n")
    with pytest.raises(AdapterError):
        netexec.load(str(f))


# --- detectors ----------------------------------------------------------------
def test_detectors_expected_findings():
    ev = _full_evidence()
    ids = {f.id for f in run_all(ev)}
    for expected in ("acl-dcsync", "acl-privesc", "kerberoast-admin", "asrep",
                     "deleg-unconstrained", "smb-signing", "smbv1",
                     "admin-access", "password-policy"):
        assert expected in ids, expected
    assert any(f.id.startswith("adcs-esc1") for f in run_all(ev))


def test_dc_excluded_from_unconstrained():
    ev = _full_evidence()
    deleg = [f for f in run_all(ev) if f.id == "deleg-unconstrained"][0]
    assert any("WS01" in a for a in deleg.affected)
    assert not any("DC01" in a for a in deleg.affected)   # DC legitimately delegates


def test_krbtgt_not_kerberoasted():
    ev = _full_evidence()
    for f in run_all(ev):
        if f.id.startswith("kerberoast"):
            assert not any("KRBTGT" in a.upper() for a in f.affected)


def test_spray_budget_unlimited():
    ev = _full_evidence()
    assert spray_budget(ev)["unlimited"] is True


# --- ranking & report ---------------------------------------------------------
def test_ranking_is_deterministic():
    ev = _full_evidence()
    f = run_all(ev)
    assert [x.id for x in rank(f)] == [x.id for x in rank(list(reversed(f)))]


def test_report_escapes_html(tmp_path):
    ev = bloodhound.load(str(SAMPLES / "bloodhound"))
    # inject a hostile name
    ev.principals[0].name = "<script>alert(1)</script>@CORP"
    ev.principals[0].has_spn = True
    ev.principals[0].admin_count = True
    out = render(run_all(ev), engagement="x", budget=None, sources=ev.sources)
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;" in out


def test_report_renders_full():
    ev = _full_evidence()
    out = render(rank(run_all(ev)), engagement="CORP", budget=spray_budget(ev),
                 sources=ev.sources)
    assert out.startswith("<!DOCTYPE html>")
    assert "Quick wins" in out and "DCSync" in out


# --- regression tests from real redteam.corp lab data -------------------------
def test_certipy_empty_result_is_not_a_crash(tmp_path):
    # Certipy v5.1.0 writes string messages, not dicts, when nothing is found.
    f = tmp_path / "c.json"
    f.write_text(json.dumps({
        "Certificate Authorities": "[!] Could not find any CAs",
        "Certificate Templates": "[!] Could not find any certificate templates"}))
    ev = certipy.load(str(f))
    assert ev.templates == []


def test_dc_detected_via_isdc_property(tmp_path):
    # SharpHound CE marks DCs with an isdc property; the Domain Controllers
    # group's Members list is empty, so group membership alone misses it.
    d = tmp_path / "bh"
    d.mkdir()
    (d / "x_computers.json").write_text(json.dumps({
        "meta": {"type": "computers", "version": 5, "count": 1},
        "data": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1000",
                  "Properties": {"name": "DC-01.X", "isdc": True, "enabled": True,
                                 "unconstraineddelegation": True}, "Aces": []}]}))
    ev = bloodhound.load(str(d))
    dc = [p for p in ev.principals if p.name == "DC-01.X"][0]
    assert dc.is_dc is True
    # and it is excluded from the unconstrained-delegation finding
    assert not any(f.id == "deleg-unconstrained" for f in run_all(ev))


def test_acl_skips_privileged_principal_over_tier0():
    from vantage.schema import Ace, Evidence, Kind, Principal
    from vantage.findings import detect_acls
    ev = Evidence()
    ev.principals.append(Principal(name="ACCOUNT OPERATORS@X", kind=Kind.GROUP, high_value=True))
    ev.aces.append(Ace(target_name="GPO CREATOR OWNERS@X", target_kind=Kind.GROUP,
                       target_high_value=True, principal_name="ACCOUNT OPERATORS@X",
                       principal_kind=Kind.GROUP, right="GenericAll"))
    assert detect_acls(ev) == []


# --- regression: domain-root HV, DCSync, RBCD (lab-validated 2026-11-30) ------
def test_domain_root_marked_high_value():
    """Domain NC root must be tier-0 so DCSync / WriteDacl over it are findings."""
    ev = bloodhound.load(str(SAMPLES / "bloodhound"))
    dom_aces = [a for a in ev.aces if a.target_name.upper() == "CORP.LOCAL"]
    assert dom_aces, "expected ACEs on the domain object"
    assert all(a.target_high_value for a in dom_aces)


def test_dcsync_over_domain_fires_for_non_tier0():
    from vantage.findings import detect_acls
    ev = bloodhound.load(str(SAMPLES / "bloodhound"))
    f = {x.id: x for x in detect_acls(ev)}
    assert "acl-dcsync" in f
    assert any("BACKUP@CORP.LOCAL" in r and "REDTEAM" not in r for r in f["acl-dcsync"].affected) \
        or any("BACKUP@CORP.LOCAL" in r for r in f["acl-dcsync"].affected)


def test_rbcd_detected_and_scoped():
    from vantage.schema import Evidence, Principal, Ace, Kind
    from vantage.findings import detect_rbcd
    ev = Evidence()
    ev.principals.append(Principal(name="ATTACKER@CORP.LOCAL", kind=Kind.USER))
    ev.principals.append(Principal(name="DA@CORP.LOCAL", kind=Kind.USER, admin_count=True))
    # non-tier-0 principal allowed to act on a host -> finding
    ev.aces.append(Ace(target_name="SRV01.CORP.LOCAL", target_kind=Kind.COMPUTER,
                       target_high_value=None, principal_name="ATTACKER@CORP.LOCAL",
                       principal_kind=Kind.USER, right="AllowedToAct"))
    out = detect_rbcd(ev)
    assert out and out[0].id == "deleg-rbcd"
    assert any("ATTACKER@CORP.LOCAL -[RBCD]-> SRV01.CORP.LOCAL" in r for r in out[0].affected)
    # a privileged principal (admin_count) is not an escalation -> no finding
    ev2 = Evidence()
    ev2.principals.append(Principal(name="DA@CORP.LOCAL", kind=Kind.USER, admin_count=True))
    ev2.aces.append(Ace(target_name="SRV01.CORP.LOCAL", target_kind=Kind.COMPUTER,
                        target_high_value=None, principal_name="DA@CORP.LOCAL",
                        principal_kind=Kind.USER, right="AllowedToAct"))
    assert detect_rbcd(ev2) == []


def test_rbcd_not_double_counted_as_privesc():
    """AllowedToAct must not also surface as a dangerous-ACL privesc edge."""
    from vantage.schema import Evidence, Principal, Ace, Kind
    from vantage.findings import detect_acls
    ev = Evidence()
    ev.principals.append(Principal(name="ATTACKER@CORP.LOCAL", kind=Kind.USER))
    ev.aces.append(Ace(target_name="DC01.CORP.LOCAL", target_kind=Kind.COMPUTER,
                       target_high_value=True, principal_name="ATTACKER@CORP.LOCAL",
                       principal_kind=Kind.USER, right="AllowedToAct"))
    assert detect_acls(ev) == []


# --- regression: password hygiene + shadow-admin detectors (2026-11-30) --------
def test_passwd_notreqd_detector():
    from vantage.schema import Evidence, Principal, Kind
    from vantage.findings import detect_passwd_notreqd
    ev = Evidence()
    ev.principals.append(Principal(name="WEAK@C", kind=Kind.USER, enabled=True, passwd_notreqd=True))
    ev.principals.append(Principal(name="OK@C", kind=Kind.USER, enabled=True, passwd_notreqd=False))
    ev.principals.append(Principal(name="DISABLED@C", kind=Kind.USER, enabled=False, passwd_notreqd=True))
    out = detect_passwd_notreqd(ev)
    assert out and out[0].affected == ["WEAK@C"]


def test_password_in_description_detector():
    from vantage.schema import Evidence, Principal, Kind
    from vantage.findings import detect_password_in_description
    ev = Evidence()
    ev.principals.append(Principal(name="LEAK@C", kind=Kind.USER,
                                   description="legacy acct - password is Winter2024! keep"))
    ev.principals.append(Principal(name="PROSE@C", kind=Kind.USER,
                                   description="must reset password at first logon"))  # no value
    ev.principals.append(Principal(name="NONE@C", kind=Kind.USER, description="service account"))
    out = detect_password_in_description(ev)
    assert out and len(out[0].affected) == 1 and out[0].affected[0].startswith("LEAK@C")


def test_shadow_admin_nested_group():
    from vantage.schema import Evidence, Principal, Kind
    from vantage.findings import detect_shadow_admin
    ev = Evidence()
    da = Principal(name="DOMAIN ADMINS@C", kind=Kind.GROUP, sid="S-1-5-21-1-1-1-512", high_value=True)
    it = Principal(name="IT-ADMINS@C", kind=Kind.GROUP, sid="S-1-5-21-1-1-1-1600")
    usr = Principal(name="SHADOW@C", kind=Kind.USER, sid="S-1-5-21-1-1-1-1601")
    adm = Principal(name="ADMINISTRATOR@C", kind=Kind.USER, sid="S-1-5-21-1-1-1-500")
    ev.principals += [da, it, usr, adm]
    ev.group_members["S-1-5-21-1-1-1-512"] = ["S-1-5-21-1-1-1-1600", "S-1-5-21-1-1-1-500"]
    ev.group_members["S-1-5-21-1-1-1-1600"] = ["S-1-5-21-1-1-1-1601"]
    out = detect_shadow_admin(ev)
    assert out
    rows = out[0].affected
    assert any("IT-ADMINS@C -> DOMAIN ADMINS@C" in r for r in rows)   # nested group flagged
    assert any(r.startswith("SHADOW@C") for r in rows)                # indirect user flagged
    assert not any("ADMINISTRATOR@C" in r for r in rows)              # default RID-500 excluded
