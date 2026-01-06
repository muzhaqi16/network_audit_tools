"""Data classes for audit findings and results"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Finding:
    """Security finding from audit"""
    host: str
    port: int
    service: str
    finding_type: str  # 'weak_credential', 'no_auth', 'vulnerable_version', 'web_default_cred'
    severity: str  # 'critical', 'high', 'medium', 'low'
    details: str
    username: Optional[str] = None
    password: Optional[str] = None
    cve: Optional[str] = None


@dataclass
class AuditResult:
    """Results for a single host"""
    ip: str
    hostname: str
    findings: list = field(default_factory=list)
