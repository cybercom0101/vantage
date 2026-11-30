"""Normalized evidence schema - the seam between adapters and detectors.

Every adapter converts one tool's output into these dataclasses. Detectors
read only these. If a field could not be determined from the source it is
left None, and detectors must treat None as "unknown", never as a value.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Kind(str, Enum):
    USER = "user"
    COMPUTER = "computer"
    GROUP = "group"


@dataclass
class Principal:
    """An AD user, computer or group, from BloodHound."""
    name: str                         # e.g. SVC-SQL@CORP.LOCAL
    kind: Kind
    sid: Optional[str] = None
    domain: Optional[str] = None
    enabled: Optional[bool] = None
    admin_count: Optional[bool] = None       # adminCount=1 (protected / privileged)
    high_value: Optional[bool] = None         # BloodHound high-value / Tier Zero
    has_spn: Optional[bool] = None            # kerberoastable if a user
    spns: list[str] = field(default_factory=list)
    dont_req_preauth: Optional[bool] = None   # AS-REP roastable
    unconstrained_delegation: Optional[bool] = None
    constrained_delegation_targets: list[str] = field(default_factory=list)
    pwd_last_set: Optional[int] = None        # epoch seconds, -1/0 = never
    operating_system: Optional[str] = None    # computers only
    is_dc: Optional[bool] = None              # computers only
    passwd_notreqd: Optional[bool] = None     # UAC PASSWD_NOTREQD
    description: Optional[str] = None          # AD description attribute


@dataclass
class Ace:
    """One inbound access-control entry: `principal` holds `right` over `target`."""
    target_name: str
    target_kind: Kind
    target_high_value: Optional[bool]
    principal_name: str
    principal_kind: Optional[Kind]
    right: str                                # GenericAll, WriteDacl, ...


@dataclass
class Host:
    """A host seen by NetExec over SMB."""
    ip: Optional[str] = None
    name: Optional[str] = None
    domain: Optional[str] = None
    os: Optional[str] = None
    is_dc: Optional[bool] = None
    smbv1: Optional[bool] = None
    signing: Optional[bool] = None            # True = signing required (good)


@dataclass
class WinCredential:
    """A credential NetExec authenticated with, and whether it was admin (Pwn3d!)."""
    principal: str                            # CORP\\user  or  user
    host: str                                 # ip or name as nxc printed it
    admin: bool = False


@dataclass
class CertTemplate:
    """A certificate template from Certipy `find`, with its flagged ESCs."""
    name: str
    ca: Optional[str] = None
    enabled: Optional[bool] = None
    # ESC id -> Certipy's description string, e.g. {"ESC1": "..."}
    vulnerabilities: dict[str, str] = field(default_factory=dict)


@dataclass
class PasswordPolicy:
    """Domain password / lockout policy."""
    min_length: Optional[int] = None
    complexity: Optional[bool] = None
    lockout_threshold: Optional[int] = None       # 0 = no lockout
    lockout_window_min: Optional[int] = None       # observation window, minutes
    lockout_duration_min: Optional[int] = None
    max_age_days: Optional[int] = None
    history_length: Optional[int] = None


@dataclass
class SourceMeta:
    tool: str
    path: str
    note: str = ""


@dataclass
class Evidence:
    """Everything ingested for one engagement."""
    principals: list[Principal] = field(default_factory=list)
    aces: list[Ace] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    credentials: list[WinCredential] = field(default_factory=list)
    templates: list[CertTemplate] = field(default_factory=list)
    policy: Optional[PasswordPolicy] = None
    sources: list[SourceMeta] = field(default_factory=list)
    # group SID -> direct member SIDs (for transitive privileged-membership checks)
    group_members: dict[str, list[str]] = field(default_factory=dict)

    def merge(self, other: "Evidence") -> None:
        self.principals += other.principals
        self.aces += other.aces
        self.hosts += other.hosts
        self.credentials += other.credentials
        self.templates += other.templates
        if other.policy is not None:
            self.policy = other.policy
        self.sources += other.sources
        self.group_members.update(other.group_members)
