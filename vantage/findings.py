"""Finding model, the ESC reference table, and the detectors.

Detectors read only the normalized Evidence and emit Findings. Each detector
derives findings strictly from fields present in the source; a missing/None
field is treated as unknown and never as a positive. No detector performs any
live action - this module only reasons over already-collected data.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .schema import Evidence, Kind

EFFORT_ORDER = ["trivial", "low", "moderate", "high"]
_DEFAULT_ADMIN_HINTS = (
    "DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS", "ADMINISTRATORS",
    "DOMAIN CONTROLLERS", "ENTERPRISE DOMAIN CONTROLLERS", "KEY ADMINS",
    "ENTERPRISE KEY ADMINS", "NT AUTHORITY", "LOCAL SYSTEM", "BUILTIN\\",
    "ACCOUNT OPERATORS", "SERVER OPERATORS", "BACKUP OPERATORS", "PRINT OPERATORS",
)


@dataclass
class Finding:
    id: str
    title: str
    impact: int                       # 0-100, business impact if exploited
    effort: str                       # trivial | low | moderate | high
    category: str
    technique: str                    # MITRE ATT&CK id + name
    summary: str                      # one line, what it is
    attack: str                       # how an attacker uses it (high level)
    fix: str
    controls: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    affected: list[str] = field(default_factory=list)

    @property
    def band(self) -> str:
        if self.impact >= 90:
            return "Critical"
        if self.impact >= 75:
            return "High"
        if self.impact >= 50:
            return "Medium"
        return "Low"


# --- ADCS ESC reference table -------------------------------------------------
# impact, short remediation, and a per-ESC attack clause. Attack descriptions
# stay high level - what the misconfiguration lets an attacker do, not a payload.
_ESC: dict[str, tuple[int, str, str]] = {
    "ESC1": (95, "Remove ENROLLEE_SUPPLIES_SUBJECT or require manager approval, and restrict enrollment to a trusted group.",
             "Any user allowed to enrol can request a certificate for an arbitrary account and authenticate as it."),
    "ESC2": (95, "Remove the Any Purpose / SubCA EKU or restrict enrollment and require approval.",
             "The Any Purpose / SubCA EKU lets an enrolled certificate authenticate as any account."),
    "ESC3": (90, "Restrict who can enrol in the Enrollment Agent template and limit agent-constrained templates.",
             "An enrolled enrolment-agent certificate can request certificates on behalf of other users."),
    "ESC4": (95, "Tighten the template's DACL so low-privileged principals cannot write to it.",
             "A principal with write access can reconfigure the template into a vulnerable state, then enrol as a privileged account."),
    "ESC5": (90, "Tighten DACLs on AD CS objects (CA, templates container) in AD.",
             "Write access over AD CS objects lets an attacker reconfigure the PKI to issue authentication certificates."),
    "ESC6": (95, "Remove EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA and restart certsvc.",
             "The CA honours an attacker-supplied SAN, so any enrolment can authenticate as a privileged account."),
    "ESC7": (90, "Remove ManageCA / Manage Certificates rights from non-tier-0 principals.",
             "CA management rights let an attacker enable vulnerable settings or issue and approve certificates."),
    "ESC8": (95, "Disable HTTP enrolment, require HTTPS with Extended Protection for Authentication (EPA), and enable signing.",
             "Coerced NTLM authentication can be relayed to the web-enrolment endpoint to obtain a certificate for a privileged account."),
    "ESC9": (85, "Apply KB5014754 strong certificate binding and remove the no-security-extension flag.",
             "Without the security extension, a certificate can be mapped to and authenticate as a more privileged account."),
    "ESC10": (85, "Enforce strong certificate mapping (StrongCertificateBindingEnforcement=2).",
              "Weak certificate mapping lets a certificate authenticate as a more privileged account."),
    "ESC11": (90, "Require RPC packet privacy / encryption on the CA (IF_ENFORCEENCRYPTICERTREQUEST).",
              "Coerced authentication can be relayed to the CA's RPC enrolment interface to obtain a certificate."),
    "ESC13": (85, "Review issuance-policy OIDs that are linked to privileged groups.",
              "A certificate from this template grants membership of a privileged group via its issuance policy."),
    "ESC14": (85, "Audit and constrain weak altSecurityIdentities explicit mappings.",
              "Weak explicit certificate mappings allow authentication as a more privileged account."),
    "ESC15": (85, "Patch the CA (CVE-2024-49019) and restrict enrolment in v1 templates.",
              "Application policies can be injected into a v1 template certificate to authenticate as a privileged account."),
    "ESC16": (95, "Re-enable the security extension on the CA and enforce strong mapping.",
              "With the security extension disabled, a certificate can be mapped to a more privileged account."),
}
_ESC_CONTROLS = ["UAE IA T5.2.3", "UAE IA T3.4.1", "CBUAE Art 8.6.3", "DFSA GEN 5.5.8"]
_ESC_REFS = ["https://posts.specterops.io/certified-pre-owned-d95910965cd2",
             "MITRE ATT&CK T1649"]


def _enabled_ok(v) -> bool:
    return v is not False          # True or unknown counts as live


def _is_default_admin(name: str) -> bool:
    up = (name or "").upper()
    return any(h in up for h in _DEFAULT_ADMIN_HINTS)


# --- detectors ----------------------------------------------------------------
def detect_adcs(ev: Evidence) -> list[Finding]:
    out = []
    for t in ev.templates:
        for esc, desc in sorted(t.vulnerabilities.items()):
            key = esc.upper().split()[0]
            impact, fix, clause = _ESC.get(
                key, (85, "Review and constrain this template/CA per Certipy's guidance.",
                      "This can typically be abused to authenticate as a privileged account."))
            out.append(Finding(
                id=f"adcs-{key.lower()}-{_slug(t.name)}",
                title=f"AD CS {key} on '{t.name}'",
                impact=impact, effort="low", category="AD CS",
                technique="T1649 Steal or Forge Authentication Certificates",
                summary=f"{key}: {t.name}" + (f" (CA {t.ca})" if t.ca and not t.name.endswith("(CA)") else ""),
                attack=f"Certipy flagged this: {desc.strip()} {clause}",
                fix=fix, controls=_ESC_CONTROLS, references=_ESC_REFS,
                affected=[t.name]))
    return out


def detect_kerberoast(ev: Evidence) -> list[Finding]:
    out = []
    admins, users = [], []
    for p in ev.principals:
        if p.kind is not Kind.USER or not p.has_spn or not _enabled_ok(p.enabled):
            continue
        if p.name.upper().startswith("KRBTGT"):
            continue
        (admins if (p.admin_count or p.high_value) else users).append(p.name)
    if admins:
        out.append(Finding(
            id="kerberoast-admin", title="Kerberoastable privileged accounts",
            impact=90, effort="low", category="Kerberos",
            technique="T1558.003 Kerberoasting",
            summary=f"{len(admins)} privileged account(s) have an SPN and can be Kerberoasted",
            attack="Any domain user can request a service ticket for these SPNs and crack it "
                   "offline. Because these accounts are privileged (adminCount / high value), "
                   "a cracked password is a direct path to high privilege.",
            fix="Move services to group-Managed Service Accounts (gMSA), or set a 25+ char "
                "random password. Remove privileged group membership from service accounts.",
            controls=["UAE IA T5.3.1", "UAE IA T5.2.3", "CBUAE Art 8.6.3", "DFSA GEN 5.5.9"],
            references=["MITRE ATT&CK T1558.003"], affected=sorted(admins)))
    if users:
        out.append(Finding(
            id="kerberoast-user", title="Kerberoastable service accounts",
            impact=60, effort="low", category="Kerberos",
            technique="T1558.003 Kerberoasting",
            summary=f"{len(users)} account(s) with an SPN can be Kerberoasted",
            attack="Any domain user can request service tickets for these SPNs and attempt to "
                   "crack them offline. Weak service-account passwords yield valid credentials.",
            fix="Use gMSAs or long random passwords (25+ chars) and review each SPN's privileges.",
            controls=["UAE IA T5.3.1", "CBUAE Art 8.6.3", "DFSA GEN 5.5.9"],
            references=["MITRE ATT&CK T1558.003"], affected=sorted(users)))
    return out


def detect_asrep(ev: Evidence) -> list[Finding]:
    names = [p.name for p in ev.principals
             if p.kind is Kind.USER and p.dont_req_preauth and _enabled_ok(p.enabled)]
    if not names:
        return []
    priv = any(p.admin_count or p.high_value for p in ev.principals
               if p.name in names)
    return [Finding(
        id="asrep", title="AS-REP roastable accounts",
        impact=85 if priv else 60, effort="low", category="Kerberos",
        technique="T1558.004 AS-REP Roasting",
        summary=f"{len(names)} account(s) have Kerberos pre-authentication disabled",
        attack="Without pre-authentication, anyone can request an AS-REP for these accounts and "
               "crack the encrypted portion offline to recover the password.",
        fix="Re-enable Kerberos pre-authentication (clear DONT_REQ_PREAUTH) on these accounts.",
        controls=["UAE IA T5.3.1", "CBUAE Art 8.6.3", "DFSA GEN 5.5.9"],
        references=["MITRE ATT&CK T1558.004"], affected=sorted(names))]


def detect_delegation(ev: Evidence) -> list[Finding]:
    out = []
    unc = [p.name for p in ev.principals
           if p.unconstrained_delegation and not p.is_dc and _enabled_ok(p.enabled)]
    if unc:
        out.append(Finding(
            id="deleg-unconstrained", title="Unconstrained delegation on non-DC hosts",
            impact=90, effort="moderate", category="Delegation",
            technique="T1187 Forced Authentication / delegation abuse",
            summary=f"{len(unc)} non-DC principal(s) configured for unconstrained delegation",
            attack="An attacker who compromises one of these hosts can coerce a DC or privileged "
                   "host to authenticate to it, capture its TGT, and impersonate it - a common "
                   "route to domain compromise.",
            fix="Remove unconstrained delegation; use constrained or resource-based constrained "
                "delegation, and add sensitive accounts to Protected Users / mark them "
                "'sensitive and cannot be delegated'.",
            controls=["UAE IA T5.2.3", "CBUAE Art 8.6.3"],
            references=["MITRE ATT&CK T1187"], affected=sorted(unc)))
    con = [p.name for p in ev.principals
           if p.constrained_delegation_targets and not p.is_dc and _enabled_ok(p.enabled)]
    if con:
        out.append(Finding(
            id="deleg-constrained", title="Constrained delegation configured",
            impact=75, effort="moderate", category="Delegation",
            technique="T1558 delegation abuse",
            summary=f"{len(con)} principal(s) have constrained delegation targets",
            attack="If one of these accounts is compromised, its delegation rights (especially "
                   "with protocol transition) can be abused to impersonate users to the target "
                   "services.",
            fix="Review each delegation, remove protocol transition where not required, and "
                "restrict to the minimum necessary services.",
            controls=["UAE IA T5.2.3", "CBUAE Art 8.6.3"],
            references=["MITRE ATT&CK T1558"], affected=sorted(con)))
    return out


def detect_acls(ev: Evidence) -> list[Finding]:
    dcsync_rights = {"DCSync", "GetChanges", "GetChangesAll"}
    # Principals that are themselves tier-0: their rights over tier-0 are not an
    # escalation, so they are not findings. Covers privileged built-in groups
    # (Account/Server/Backup/Print Operators, etc.) whether or not the name hints
    # catch them.
    privileged = {p.name for p in ev.principals if p.high_value or p.admin_count}
    buckets: dict[tuple, set] = {}
    for a in ev.aces:
        if not a.target_high_value:
            continue
        if _is_default_admin(a.principal_name) or a.principal_name in privileged:
            continue
        kind = "dcsync" if a.right in dcsync_rights else "privesc"
        buckets.setdefault((kind,), set()).add(
            f"{a.principal_name} -[{a.right}]-> {a.target_name}")
    out = []
    if ("dcsync",) in buckets:
        rows = sorted(buckets[("dcsync",)])
        out.append(Finding(
            id="acl-dcsync", title="DCSync rights held by non-tier-0 principals",
            impact=95, effort="low", category="ACL abuse",
            technique="T1003.006 DCSync",
            summary=f"{len(rows)} non-admin principal(s) can replicate directory secrets",
            attack="These principals hold replication rights on the domain and can perform a "
                   "DCSync to pull password hashes for any account, including krbtgt and Domain "
                   "Admins.",
            fix="Remove Get-Changes / Get-Changes-All (replication) rights from all but Domain "
                "Controllers and designated sync accounts.",
            controls=["UAE IA T5.2.3", "CBUAE Art 8.6.3"],
            references=["MITRE ATT&CK T1003.006"], affected=rows))
    if ("privesc",) in buckets:
        rows = sorted(buckets[("privesc",)])
        out.append(Finding(
            id="acl-privesc", title="Dangerous ACLs over high-value objects",
            impact=90, effort="low", category="ACL abuse",
            technique="T1222 / T1098 ACL abuse",
            summary=f"{len(rows)} control relationship(s) let non-admins take over tier-0 objects",
            attack="Each edge lets a non-privileged principal modify a high-value object - for "
                   "example reset its password, add themselves to a group, or write a shadow "
                   "credential - and escalate to its privileges.",
            fix="Review and remove these rights. High-value objects should be writable only by "
                "tier-0 administrators.",
            controls=["UAE IA T5.2.3", "UAE IA T5.2.4", "CBUAE Art 8.6.3"],
            references=["MITRE ATT&CK T1098"], affected=rows))
    return out


def detect_smb(ev: Evidence) -> list[Finding]:
    out = []
    unsigned = [h for h in ev.hosts if h.signing is False]
    if unsigned:
        dc = [h for h in unsigned if h.is_dc]
        names = [f"{h.name or '?'} ({h.ip})" for h in unsigned]
        out.append(Finding(
            id="smb-signing", title="SMB signing not required" + (" (incl. a DC)" if dc else ""),
            impact=90 if dc else 70, effort="moderate", category="Network",
            technique="T1557.001 LLMNR/NBT-NS poisoning and SMB relay",
            summary=f"{len(unsigned)} host(s) do not require SMB signing",
            attack="Captured or coerced NTLM authentication can be relayed to these hosts without "
                   "signing to gain code execution or admin access. Signing disabled on a Domain "
                   "Controller is especially dangerous.",
            fix="Require SMB signing via GPO (Microsoft network server: Digitally sign "
                "communications - always). Enforce on Domain Controllers first.",
            controls=["UAE IA T4.1.1", "CBUAE Art 8.6.3", "DFSA GEN 5.5.7"],
            references=["MITRE ATT&CK T1557.001"], affected=names))
    v1 = [f"{h.name or '?'} ({h.ip})" for h in ev.hosts if h.smbv1]
    if v1:
        out.append(Finding(
            id="smbv1", title="SMBv1 enabled", impact=65, effort="moderate",
            category="Network", technique="T1210 Exploitation of Remote Services",
            summary=f"{len(v1)} host(s) still have SMBv1 enabled",
            attack="SMBv1 is obsolete and exposed to remote code-execution exploits "
                   "(for example EternalBlue) and downgrade attacks.",
            fix="Disable SMBv1 everywhere; confirm no legacy device depends on it first.",
            controls=["UAE IA T4.1.1", "CBUAE Art 8.8", "DFSA GEN 5.5.11"],
            references=["MITRE ATT&CK T1210"], affected=v1))
    return out


def detect_pwned(ev: Evidence) -> list[Finding]:
    rows = sorted({f"{c.principal} @ {c.host}" for c in ev.credentials if c.admin})
    if not rows:
        return []
    return [Finding(
        id="admin-access", title="Confirmed administrative access",
        impact=85, effort="trivial", category="Access",
        technique="T1078 Valid Accounts",
        summary=f"{len(rows)} credential/host pair(s) already have admin (Pwn3d!)",
        attack="These credentials already grant local administrator on the listed hosts - an "
               "immediate foothold for credential dumping and lateral movement.",
        fix="Rotate exposed credentials, enforce LAPS for unique local admin passwords, and "
            "restrict where privileged accounts can log in.",
        controls=["UAE IA T5.2.3", "CBUAE Art 8.6.3"],
        references=["MITRE ATT&CK T1078"], affected=rows)]


def detect_policy(ev: Evidence) -> list[Finding]:
    p = ev.policy
    if p is None:
        return []
    issues = []
    impact = 40
    if p.lockout_threshold == 0:
        issues.append("no account lockout (threshold 0) - unlimited password spraying")
        impact = max(impact, 70)
    if p.min_length is not None and p.min_length < 8:
        issues.append(f"minimum password length is {p.min_length}")
        impact = max(impact, 60)
    elif p.min_length is not None and p.min_length < 12:
        issues.append(f"minimum password length is {p.min_length} (below 12)")
        impact = max(impact, 50)
    if p.complexity is False:
        issues.append("password complexity disabled")
        impact = max(impact, 55)
    if not issues:
        return []
    return [Finding(
        id="password-policy", title="Weak domain password policy",
        impact=impact, effort="low", category="Credentials",
        technique="T1110 Brute Force / Password Spraying",
        summary="; ".join(issues),
        attack="A weak policy makes password spraying and offline cracking far more likely to "
               "succeed, especially combined with roastable accounts above.",
        fix="Raise minimum length to 14+, enable complexity, set a lockout threshold "
            "(e.g. 5-10) with a sensible observation window, and deploy a banned-password list.",
        controls=["UAE IA T5.3.1", "UAE IA T5.4.1", "CBUAE Art 8.6.3", "DFSA GEN 5.5.9"],
        references=["MITRE ATT&CK T1110"],
        affected=[f"min_length={p.min_length}", f"lockout_threshold={p.lockout_threshold}",
                  f"complexity={p.complexity}"])]


def spray_budget(ev: Evidence) -> dict | None:
    """Safe password-spray budget from the lockout policy (operational aid)."""
    p = ev.policy
    if p is None or p.lockout_threshold is None:
        return None
    if p.lockout_threshold == 0:
        return {"unlimited": True, "window_min": p.lockout_window_min}
    safe = max(0, p.lockout_threshold - 2)      # leave a margin of 1 below threshold-1
    return {"unlimited": False, "threshold": p.lockout_threshold,
            "attempts_per_window": safe, "window_min": p.lockout_window_min}


ALL_DETECTORS = [
    detect_adcs, detect_acls, detect_kerberoast, detect_asrep,
    detect_delegation, detect_smb, detect_pwned, detect_policy,
]


def run_all(ev: Evidence) -> list[Finding]:
    out: list[Finding] = []
    for d in ALL_DETECTORS:
        out.extend(d(ev))
    return out


def _slug(s: str) -> str:
    return "".join(c.lower() if c.isalnum() else "-" for c in s).strip("-")[:40]
