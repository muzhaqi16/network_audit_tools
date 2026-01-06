"""Host discovery functions"""

import socket
import subprocess
import platform
import re
from datetime import datetime
from typing import Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..colors import Colors, safe_print
from .models import HostInfo


class HostDiscovery:
    """Optimized host discovery with parallel execution"""

    def __init__(self, timeout: float = 1.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self.is_windows = platform.system().lower() == 'windows'
        self._dns_cache = {}  # Cache DNS lookups

    def ping_host(self, ip: str) -> Optional[Tuple[str, float, int]]:
        """Ping a host and return (ip, response_time_ms, ttl) if alive"""
        ip_str = str(ip)
        try:
            if self.is_windows:
                cmd = ['ping', '-n', '1', '-w', str(int(self.timeout * 1000)), ip_str]
            else:
                cmd = ['ping', '-c', '1', '-W', str(int(self.timeout)), ip_str]

            start = datetime.now()
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout + 1
            )
            elapsed = (datetime.now() - start).total_seconds() * 1000

            if result.returncode == 0:
                ttl = self._extract_ttl(result.stdout.decode('utf-8', errors='ignore'))
                return (ip_str, elapsed, ttl)
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        return None

    def _extract_ttl(self, ping_output: str) -> Optional[int]:
        """Extract TTL value from ping output"""
        match = re.search(r'ttl[=:](\d+)', ping_output, re.IGNORECASE)
        return int(match.group(1)) if match else None

    def guess_os(self, ttl: Optional[int]) -> str:
        """Guess OS based on TTL value"""
        if ttl is None:
            return "Unknown"
        elif ttl <= 64:
            return "Linux/Unix/macOS"
        elif ttl <= 128:
            return "Windows"
        elif ttl <= 255:
            return "Network Device/Solaris"
        return "Unknown"

    def get_hostname(self, ip: str) -> str:
        """Try to resolve hostname from IP with caching"""
        if ip in self._dns_cache:
            return self._dns_cache[ip]

        try:
            hostname = socket.gethostbyaddr(ip)[0]
            self._dns_cache[ip] = hostname
            return hostname
        except (socket.herror, socket.gaierror, socket.timeout):
            self._dns_cache[ip] = "Unknown"
            return "Unknown"

    def get_mac_address(self, ip: str) -> str:
        """Try to get MAC address from ARP cache"""
        try:
            if self.is_windows:
                result = subprocess.run(
                    ['arp', '-a', ip],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=2
                )
                for line in result.stdout.split('\n'):
                    if ip in line:
                        parts = line.split()
                        for part in parts:
                            if '-' in part and len(part) == 17:
                                return part.replace('-', ':').lower()
            else:
                result = subprocess.run(
                    ['arp', '-n', ip],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=2
                )
                for line in result.stdout.split('\n'):
                    if ip in line:
                        parts = line.split()
                        for part in parts:
                            if ':' in part and len(part) == 17:
                                return part.lower()
        except Exception:
            pass
        return "N/A"

    def discover_hosts(self, ip_list: list, threads: int = 100, quiet: bool = False) -> list[HostInfo]:
        """Discover active hosts with parallel ping"""
        hosts = []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(self.ping_host, ip): ip for ip in ip_list}

            for future in as_completed(futures):
                result = future.result()
                if result:
                    ip, response_time, ttl = result
                    host = HostInfo(
                        ip=ip,
                        ttl=ttl,
                        os_guess=self.guess_os(ttl),
                        response_time_ms=round(response_time, 2)
                    )
                    hosts.append(host)

                    if not quiet:
                        safe_print(f"{Colors.GREEN}[+] Found: {ip} (TTL: {ttl}, ~{host.os_guess}){Colors.RESET}")

        return hosts

    def gather_host_info(self, hosts: list[HostInfo], threads: int = 50) -> list[HostInfo]:
        """Gather hostname and MAC for all hosts in parallel"""
        def gather_info(host: HostInfo) -> HostInfo:
            host.hostname = self.get_hostname(host.ip)
            host.mac = self.get_mac_address(host.ip)
            return host

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(gather_info, host) for host in hosts]
            for future in as_completed(futures):
                future.result()  # Updates in place

        return hosts
