"""Optimized port scanning with banner grabbing"""

import socket
import re
from typing import Optional, Tuple, List
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor, as_completed

from .models import PortInfo, HostInfo
from .ports import get_service_name, PRIORITY_PORTS
from .udp_probes import UDPScanner, COMMON_UDP_PORTS


class PortScanner:
    """Optimized TCP port scanner with parallel execution"""

    def __init__(self, timeout: float = 1.0, grab_banners: bool = False, verbose: bool = False):
        self.timeout = timeout
        self.grab_banners = grab_banners
        self.verbose = verbose

        # Banner probes for different services
        self._probes = {
            80: b"HEAD / HTTP/1.0\r\n\r\n",
            443: b"HEAD / HTTP/1.0\r\n\r\n",
            8080: b"HEAD / HTTP/1.0\r\n\r\n",
            8443: b"HEAD / HTTP/1.0\r\n\r\n",
            25: b"EHLO scanner\r\n",
            21: b"",  # FTP sends banner automatically
            22: b"",  # SSH sends banner automatically
            110: b"",
            143: b"",
        }

        # Version extraction patterns
        self._version_patterns = [
            r'SSH-[\d.]+-(\S+)',
            r'Server:\s*(\S+)',
            r'(Apache/[\d.]+)',
            r'(nginx/[\d.]+)',
            r'(OpenSSH[_\d.p]+)',
            r'MySQL\s+([\d.]+)',
            r'PostgreSQL\s+([\d.]+)',
            r'(dropbear[_\d.]+)',
        ]

    def scan_port(self, ip: str, port: int) -> Optional[PortInfo]:
        """Scan a single port with optional banner grab"""
        try:
            with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))

                if result == 0:
                    service = get_service_name(port)
                    banner = None
                    version = None

                    if self.grab_banners:
                        banner, version = self._grab_banner(ip, port)

                    return PortInfo(
                        port=port,
                        service=service,
                        banner=banner,
                        version=version
                    )
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        return None

    def _grab_banner(self, ip: str, port: int) -> Tuple[Optional[str], Optional[str]]:
        """Grab service banner and extract version"""
        try:
            with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
                sock.settimeout(2)
                sock.connect((ip, port))

                probe = self._probes.get(port, b"")
                if probe:
                    sock.send(probe)

                raw_data = sock.recv(1024)

                # Handle binary protocols specially
                if port == 3306:
                    return self._parse_mysql_banner(raw_data)
                if port == 5432:
                    return self._parse_postgres_banner(raw_data)
                if port == 27017:
                    return "MongoDB", None

                banner = raw_data.decode('utf-8', errors='ignore').strip()
                banner = self._clean_banner(banner)

                if banner:
                    version = self._parse_version(banner)
                    # Truncate long banners
                    if len(banner) > 200:
                        banner = banner[:200] + "..."
                    return banner, version
        except Exception:
            pass
        return None, None

    def _parse_mysql_banner(self, raw_data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse MySQL handshake packet to extract version"""
        try:
            if len(raw_data) < 10:
                return "MySQL", None
            # MySQL packet: [3 bytes length][1 byte seq][1 byte protocol][null-term version]
            # Version string starts at byte 5, null-terminated
            version_end = raw_data.find(b'\x00', 5)
            if version_end > 5:
                version = raw_data[5:version_end].decode('utf-8', errors='ignore')
                if version and version[0].isdigit():
                    return f"MySQL {version}", version
        except Exception:
            pass
        return "MySQL", None

    def _parse_postgres_banner(self, raw_data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse PostgreSQL response - requires auth handshake, just identify"""
        # PostgreSQL doesn't send version in initial response
        return "PostgreSQL", None

    def _clean_banner(self, banner: str) -> str:
        """Remove non-printable characters from banner"""
        # Keep only printable ASCII and common whitespace
        cleaned = ''.join(c if c.isprintable() or c in '\n\r\t' else ' ' for c in banner)
        # Normalize whitespace
        return ' '.join(cleaned.split())

    def _parse_version(self, banner: str) -> Optional[str]:
        """Extract version from banner"""
        for pattern in self._version_patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    def scan_host(self, host: HostInfo, ports: list[int], max_workers: int = 50) -> HostInfo:
        """Scan multiple ports on a host in parallel"""
        # Sort ports by priority (most likely open first)
        sorted_ports = sorted(ports, key=lambda p: (p not in PRIORITY_PORTS, p))

        open_ports = []
        with ThreadPoolExecutor(max_workers=min(max_workers, len(sorted_ports))) as executor:
            futures = {executor.submit(self.scan_port, host.ip, port): port for port in sorted_ports}

            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)

        # Sort by port number for output
        host.open_ports = sorted(open_ports, key=lambda x: x.port)
        return host

    def scan_hosts(self, hosts: list[HostInfo], ports: list[int],
                   max_workers: int = 50, callback=None) -> list[HostInfo]:
        """Scan ports on multiple hosts"""
        for i, host in enumerate(hosts):
            host = self.scan_host(host, ports, max_workers)
            if callback:
                callback(i + 1, len(hosts), host)
        return hosts

    def scan_udp_ports(self, ip: str, ports: List[int] = None) -> List[PortInfo]:
        """Scan UDP ports with protocol-specific probes"""
        if ports is None:
            ports = COMMON_UDP_PORTS

        udp_scanner = UDPScanner(timeout=self.timeout * 2)  # UDP needs longer timeout
        results = []

        for port in ports:
            result = udp_scanner.scan_port(ip, port)
            if result:
                results.append(PortInfo(
                    port=result.port,
                    service=result.service,
                    banner=result.response,
                    version=result.version,
                    protocol='udp'
                ))

        return results

    def scan_host_full(self, host: HostInfo, tcp_ports: list[int],
                       udp_ports: list[int] = None, max_workers: int = 50) -> HostInfo:
        """Scan both TCP and UDP ports on a host"""
        # TCP scan
        host = self.scan_host(host, tcp_ports, max_workers)

        # UDP scan (if requested)
        if udp_ports:
            udp_results = self.scan_udp_ports(host.ip, udp_ports)
            # Mark existing ports as TCP and add UDP results
            for port in host.open_ports:
                if not hasattr(port, 'protocol') or not port.protocol:
                    port.protocol = 'tcp'
            host.open_ports.extend(udp_results)
            # Re-sort by port number
            host.open_ports = sorted(host.open_ports, key=lambda x: (x.port, x.protocol or 'tcp'))

        return host
