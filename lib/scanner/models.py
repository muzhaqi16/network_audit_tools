"""Data models for network scanning"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class PortInfo:
    """Information about a scanned port"""
    port: int
    service: str
    state: str = "open"
    banner: Optional[str] = None
    version: Optional[str] = None
    protocol: str = "tcp"  # tcp or udp


@dataclass
class HostInfo:
    """Information about a discovered host"""
    ip: str
    hostname: str = "Unknown"
    mac: str = "N/A"
    os_guess: str = "Unknown"
    ttl: Optional[int] = None
    open_ports: list = field(default_factory=list)
    response_time_ms: Optional[float] = None

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization"""
        return {
            'ip': self.ip,
            'hostname': self.hostname,
            'mac': self.mac,
            'os_guess': self.os_guess,
            'ttl': self.ttl,
            'response_time_ms': self.response_time_ms,
            'open_ports': [
                {
                    'port': p.port,
                    'service': p.service,
                    'state': p.state,
                    'banner': p.banner,
                    'version': p.version,
                    'protocol': getattr(p, 'protocol', 'tcp'),
                }
                for p in self.open_ports
            ]
        }
