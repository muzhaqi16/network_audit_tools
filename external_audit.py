#!/usr/bin/env python3
"""
External Exposure Auditor
Scans your public IP to identify services exposed to the internet.
"""

import argparse
import json
import socket
import sys
import os
from datetime import datetime
from typing import Optional

# Add lib to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.testers.fingerprint import WebFingerprinter


class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'


# Risk levels for exposed services
EXPOSURE_RISKS = {
    # CRITICAL - Never expose these
    22: ('SSH', 'CRITICAL', 'Brute force target, use VPN instead'),
    23: ('Telnet', 'CRITICAL', 'Cleartext authentication, never expose'),
    3389: ('RDP', 'CRITICAL', 'Major ransomware attack vector'),
    445: ('SMB', 'CRITICAL', 'Ransomware/worm attack vector'),
    139: ('NetBIOS', 'CRITICAL', 'Windows attack vector'),
    2049: ('NFS', 'CRITICAL', 'Full system access if misconfigured'),
    111: ('RPC', 'CRITICAL', 'Can leak service information'),

    # HIGH - Should not be exposed without strong auth
    21: ('FTP', 'HIGH', 'Cleartext auth, use SFTP instead'),
    25: ('SMTP', 'HIGH', 'Email relay abuse'),
    53: ('DNS', 'HIGH', 'DNS amplification attacks'),
    110: ('POP3', 'HIGH', 'Cleartext email access'),
    143: ('IMAP', 'HIGH', 'Cleartext email access'),
    3306: ('MySQL', 'HIGH', 'Database breach risk'),
    5432: ('PostgreSQL', 'HIGH', 'Database breach risk'),
    6379: ('Redis', 'CRITICAL', 'Often no auth, RCE possible'),
    27017: ('MongoDB', 'CRITICAL', 'Often no auth, data breach'),
    5900: ('VNC', 'HIGH', 'Remote desktop access'),
    5901: ('VNC', 'HIGH', 'Remote desktop access'),
    11211: ('Memcached', 'HIGH', 'DDoS amplification'),
    9200: ('Elasticsearch', 'HIGH', 'Data breach risk'),

    # MEDIUM - Use caution
    80: ('HTTP', 'MEDIUM', 'Ensure proper security headers'),
    443: ('HTTPS', 'LOW', 'Expected for web services'),
    8080: ('HTTP-Alt', 'MEDIUM', 'Web service, verify intentional'),
    8443: ('HTTPS-Alt', 'MEDIUM', 'Web service, verify intentional'),
    8006: ('Proxmox', 'MEDIUM', 'Admin interface exposed'),
    9000: ('Portainer', 'MEDIUM', 'Docker admin exposed'),
    5001: ('Synology', 'MEDIUM', 'NAS admin exposed'),
    32400: ('Plex', 'LOW', 'Media server, generally OK'),

    # NAS/Media - Depends on use case
    8096: ('Jellyfin', 'LOW', 'Media server'),
    8989: ('Sonarr', 'MEDIUM', 'Verify API key required'),
    7878: ('Radarr', 'MEDIUM', 'Verify API key required'),
    9696: ('Prowlarr', 'MEDIUM', 'Indexer, API key required'),
}


class ExternalExposureAuditor:
    """Scan public IP for exposed services"""

    def __init__(self, timeout: float = 3.0, shodan_key: Optional[str] = None):
        self.timeout = timeout
        self.shodan_key = shodan_key
        self.fingerprinter = WebFingerprinter(timeout=timeout)
        self._requests = None

    @property
    def requests(self):
        """Lazy load requests"""
        if self._requests is None:
            try:
                import requests
                self._requests = requests
            except ImportError:
                return None
        return self._requests

    def get_public_ip(self) -> Optional[str]:
        """Get public IP from multiple services for reliability"""
        services = [
            'https://api.ipify.org',
            'https://ifconfig.me/ip',
            'https://icanhazip.com',
            'https://checkip.amazonaws.com',
            'https://api.my-ip.io/ip',
        ]

        if not self.requests:
            print(f"{Colors.RED}[!] requests module not available{Colors.RESET}")
            return None

        for service in services:
            try:
                resp = self.requests.get(service, timeout=self.timeout)
                if resp.status_code == 200:
                    ip = resp.text.strip()
                    # Basic validation
                    socket.inet_aton(ip)
                    return ip
            except Exception:
                continue

        return None

    def scan_port(self, ip: str, port: int) -> bool:
        """Check if a port is open on the given IP"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except Exception:
            return False

    def scan_common_ports(self, ip: str, quick: bool = False) -> dict:
        """Scan common ports on the public IP"""
        if quick:
            ports = [21, 22, 23, 25, 53, 80, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017]
        else:
            ports = [
                20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5901,
                6379, 8000, 8006, 8080, 8443, 8888, 9000, 9090, 9200, 11211,
                27017, 32400, 5001, 8096, 8989, 7878, 9696
            ]

        results = {}
        total = len(ports)

        print(f"\n{Colors.CYAN}[*] Scanning {total} ports on {ip}...{Colors.RESET}")

        for i, port in enumerate(ports, 1):
            sys.stdout.write(f"\r    Progress: {i}/{total} ports checked")
            sys.stdout.flush()

            if self.scan_port(ip, port):
                results[port] = {'open': True}

                # Try to fingerprint HTTP services
                if port in (80, 443, 8080, 8443, 3000, 5000, 8000, 8006, 8096, 8989, 7878, 9000, 32400):
                    detected = self.fingerprinter.fingerprint(ip, port)
                    if detected:
                        results[port]['service'] = detected

        print()  # Newline after progress
        return results

    def shodan_lookup(self, ip: str) -> Optional[dict]:
        """Query Shodan for information about the IP"""
        if not self.shodan_key:
            return None

        try:
            import shodan
            api = shodan.Shodan(self.shodan_key)
            return api.host(ip)
        except ImportError:
            print(f"{Colors.YELLOW}[!] shodan module not installed. Run: pip install shodan{Colors.RESET}")
            return None
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Shodan lookup failed: {e}{Colors.RESET}")
            return None

    def compare_with_internal(self, external_results: dict, internal_file: str) -> dict:
        """Compare external exposure with internal scan results"""
        comparison = {
            'external_only': [],
            'correctly_internal': [],
            'expected_external': [],
        }

        try:
            with open(internal_file, 'r') as f:
                internal_data = json.load(f)
        except Exception as e:
            print(f"{Colors.YELLOW}[!] Could not load internal scan: {e}{Colors.RESET}")
            return comparison

        # Extract internal ports (from any host, as NAT could forward to any)
        internal_ports = set()
        for host in internal_data.get('hosts', []):
            for port_info in host.get('ports', []):
                if isinstance(port_info, dict):
                    internal_ports.add(port_info.get('port'))
                else:
                    internal_ports.add(port_info)

        for port in external_results:
            if port in internal_ports:
                if port in (80, 443, 32400):  # Expected to be exposed
                    comparison['expected_external'].append(port)
                else:
                    comparison['correctly_internal'].append(port)
            else:
                comparison['external_only'].append(port)

        return comparison

    def correlate_exposure(self, public_ip: str, external_ports: dict, internal_scan: dict) -> dict:
        """
        Correlate external ports to internal services.
        Maps which internal host/service is behind each externally exposed port.
        """
        correlation = {
            'public_ip': public_ip,
            'mapped': {},           # port -> internal service info
            'internal_only': [],    # high-risk ports correctly not exposed
            'warnings': [],         # potential issues
            'unmapped': [],         # external ports with no clear internal match
        }

        # High-risk ports that should never be exposed
        high_risk_ports = {22, 23, 445, 139, 3306, 5432, 6379, 27017, 2049, 3389}

        # Build internal service map: port -> list of hosts with that port
        internal_services = {}
        for host in internal_scan.get('hosts', []):
            host_ip = host.get('ip')
            hostname = host.get('hostname')

            for port_info in host.get('open_ports', []):
                if isinstance(port_info, dict):
                    port_num = port_info.get('port')
                    service = port_info.get('service')
                    version = port_info.get('version')
                    banner = port_info.get('banner')
                else:
                    port_num = port_info
                    service = None
                    version = None
                    banner = None

                if port_num not in internal_services:
                    internal_services[port_num] = []

                internal_services[port_num].append({
                    'ip': host_ip,
                    'hostname': hostname,
                    'service': service,
                    'version': version,
                    'banner': banner,
                })

        # Map external ports to internal services
        for ext_port, ext_info in external_ports.items():
            ext_service = ext_info.get('service')

            if ext_port in internal_services:
                internal_hosts = internal_services[ext_port]

                # Try to find best match by fingerprint
                best_match = None
                if ext_service:
                    for host_info in internal_hosts:
                        int_service = host_info.get('service') or ''
                        int_banner = host_info.get('banner') or ''
                        # Match by service name or banner content
                        if (ext_service.lower() in int_service.lower() or
                            ext_service.lower() in int_banner.lower()):
                            best_match = host_info
                            break

                # If no fingerprint match, use first host (NAT likely points to one)
                if not best_match:
                    best_match = internal_hosts[0]

                correlation['mapped'][ext_port] = {
                    'external_service': ext_service,
                    'internal_ip': best_match['ip'],
                    'internal_hostname': best_match.get('hostname'),
                    'internal_service': best_match.get('service'),
                    'internal_version': best_match.get('version'),
                    'all_internal_hosts': len(internal_hosts),
                }

                # Flag high-risk exposed ports
                if ext_port in high_risk_ports:
                    correlation['warnings'].append({
                        'port': ext_port,
                        'severity': 'CRITICAL',
                        'message': f'High-risk port {ext_port} exposed externally → {best_match["ip"]}',
                    })
            else:
                # External port with no internal match - might be router service
                correlation['unmapped'].append({
                    'port': ext_port,
                    'service': ext_service,
                    'message': f'External port {ext_port} has no matching internal service (router/firewall?)',
                })

        # Identify correctly internal-only services (high-risk ports NOT exposed)
        exposed_ports = set(external_ports.keys())
        for port_num in high_risk_ports:
            if port_num in internal_services and port_num not in exposed_ports:
                correlation['internal_only'].append({
                    'port': port_num,
                    'hosts': len(internal_services[port_num]),
                    'service': EXPOSURE_RISKS.get(port_num, (None,))[0],
                })

        return correlation

    def print_correlation_report(self, correlation: dict):
        """Print a formatted correlation report"""
        print(f"\n{Colors.BOLD}{'═' * 65}{Colors.RESET}")
        print(f"{Colors.BOLD}EXPOSURE CORRELATION{Colors.RESET}")
        print(f"{Colors.BOLD}{'═' * 65}{Colors.RESET}")
        print(f"Public IP: {correlation['public_ip']}")

        # Mapped services
        if correlation['mapped']:
            print(f"\n{Colors.CYAN}External Port → Internal Service{Colors.RESET}")
            print("─" * 65)
            for port, info in sorted(correlation['mapped'].items()):
                ext_svc = info.get('external_service') or 'Unknown'
                int_ip = info['internal_ip']
                int_host = info.get('internal_hostname') or ''
                int_svc = info.get('internal_service') or ext_svc

                host_str = f"{int_ip}"
                if int_host:
                    host_str += f" ({int_host})"

                # Highlight critical exposures
                if port in {22, 23, 445, 3306, 5432, 6379, 27017, 3389}:
                    print(f"  {Colors.RED}Port {port:5} → {host_str} - {int_svc} [!]{Colors.RESET}")
                else:
                    print(f"  Port {port:5} → {host_str} - {int_svc}")

        # Warnings
        if correlation['warnings']:
            print(f"\n{Colors.RED}{Colors.BOLD}⚠ WARNINGS:{Colors.RESET}")
            for warn in correlation['warnings']:
                print(f"  {Colors.RED}[{warn['severity']}] {warn['message']}{Colors.RESET}")

        # Unmapped external ports
        if correlation['unmapped']:
            print(f"\n{Colors.YELLOW}External ports without internal match:{Colors.RESET}")
            for item in correlation['unmapped']:
                print(f"  Port {item['port']} ({item.get('service', 'Unknown')}) - likely router/firewall service")

        # Internal-only (correctly not exposed)
        if correlation['internal_only']:
            print(f"\n{Colors.GREEN}✓ Correctly Internal-Only (not exposed):{Colors.RESET}")
            for item in sorted(correlation['internal_only'], key=lambda x: x['port']):
                svc = item.get('service') or 'Service'
                print(f"  ✓ Port {item['port']} ({svc}) - {item['hosts']} internal hosts")

        print(f"{'═' * 65}\n")

    def generate_report(self, ip: str, results: dict, shodan_data: Optional[dict] = None) -> str:
        """Generate a formatted report of findings"""
        lines = []
        lines.append("")
        lines.append("=" * 60)
        lines.append(f"{Colors.BOLD}EXTERNAL EXPOSURE AUDIT REPORT{Colors.RESET}")
        lines.append("=" * 60)
        lines.append(f"Public IP: {ip}")
        lines.append(f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        if not results:
            lines.append(f"{Colors.GREEN}[+] No exposed ports detected from external scan{Colors.RESET}")
            lines.append("    (Note: Your ISP may block port scans, or you're behind CGNAT)")
            return '\n'.join(lines)

        # Categorize findings
        critical = []
        high = []
        medium = []
        low = []
        unknown = []

        for port, info in results.items():
            risk_info = EXPOSURE_RISKS.get(port)
            if risk_info:
                service_name, risk_level, advice = risk_info
            else:
                service_name = info.get('service', 'Unknown')
                risk_level = 'UNKNOWN'
                advice = 'Verify if intentional exposure'

            # Override service name if fingerprinted
            if 'service' in info:
                service_name = info['service']

            entry = (port, service_name, advice)

            if risk_level == 'CRITICAL':
                critical.append(entry)
            elif risk_level == 'HIGH':
                high.append(entry)
            elif risk_level == 'MEDIUM':
                medium.append(entry)
            elif risk_level == 'LOW':
                low.append(entry)
            else:
                unknown.append(entry)

        # Report critical issues
        if critical:
            lines.append(f"{Colors.RED}{Colors.BOLD}[CRITICAL] The following services should NEVER be exposed:{Colors.RESET}")
            for port, service, advice in critical:
                lines.append(f"  {Colors.RED}Port {port} ({service}){Colors.RESET}")
                lines.append(f"    └─ {advice}")
            lines.append("")

        if high:
            lines.append(f"{Colors.YELLOW}[HIGH RISK] The following services require strong authentication:{Colors.RESET}")
            for port, service, advice in high:
                lines.append(f"  {Colors.YELLOW}Port {port} ({service}){Colors.RESET}")
                lines.append(f"    └─ {advice}")
            lines.append("")

        if medium:
            lines.append(f"{Colors.BLUE}[MEDIUM] Verify these are intentionally exposed:{Colors.RESET}")
            for port, service, advice in medium:
                lines.append(f"  Port {port} ({service})")
                lines.append(f"    └─ {advice}")
            lines.append("")

        if low:
            lines.append(f"{Colors.GREEN}[OK] Expected exposures:{Colors.RESET}")
            for port, service, advice in low:
                lines.append(f"  {Colors.GREEN}Port {port} ({service}){Colors.RESET}")
            lines.append("")

        if unknown:
            lines.append(f"[UNKNOWN] Unrecognized exposed ports:")
            for port, service, advice in unknown:
                lines.append(f"  Port {port} ({service})")
            lines.append("")

        # Add Shodan data if available
        if shodan_data:
            lines.append("-" * 60)
            lines.append(f"{Colors.CYAN}Shodan Intelligence:{Colors.RESET}")
            if 'org' in shodan_data:
                lines.append(f"  Organization: {shodan_data['org']}")
            if 'isp' in shodan_data:
                lines.append(f"  ISP: {shodan_data['isp']}")
            if 'vulns' in shodan_data:
                lines.append(f"  {Colors.RED}Known CVEs: {', '.join(shodan_data['vulns'])}{Colors.RESET}")
            if 'ports' in shodan_data:
                lines.append(f"  Historical open ports: {shodan_data['ports']}")
            lines.append("")

        lines.append("=" * 60)
        lines.append(f"{Colors.BOLD}RECOMMENDATIONS:{Colors.RESET}")
        lines.append("")

        if critical or high:
            lines.append("1. Close all CRITICAL and HIGH risk ports immediately")
            lines.append("2. Use a VPN for remote access instead of exposing services")
            lines.append("3. If exposure is required, use a reverse proxy with authentication")
            lines.append("4. Enable firewall rules to restrict source IPs if possible")
        else:
            lines.append("Your external exposure appears reasonable.")
            lines.append("Continue monitoring for unintended changes.")

        lines.append("")
        lines.append("=" * 60)

        return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='External Exposure Auditor - Check what services are visible from the internet'
    )
    parser.add_argument('--target', '-t', help='Specific public IP to scan (default: auto-detect)')
    parser.add_argument('--quick', '-q', action='store_true', help='Quick scan (fewer ports)')
    parser.add_argument('--compare', '-c', help='Compare with internal scan JSON file')
    parser.add_argument('--shodan', action='store_true', help='Query Shodan for additional intel')
    parser.add_argument('--shodan-key', help='Shodan API key (or set SHODAN_API_KEY env var)')
    parser.add_argument('--timeout', type=float, default=3.0, help='Connection timeout in seconds')
    parser.add_argument('--output', '-o', help='Save report to file')
    parser.add_argument('--json', action='store_true', help='Output results as JSON')

    args = parser.parse_args()

    print(f"\n{Colors.BOLD}External Exposure Auditor{Colors.RESET}")
    print("-" * 40)

    # Get Shodan key
    shodan_key = args.shodan_key or os.environ.get('SHODAN_API_KEY')

    auditor = ExternalExposureAuditor(
        timeout=args.timeout,
        shodan_key=shodan_key
    )

    # Get target IP
    if args.target:
        ip = args.target
        print(f"{Colors.CYAN}[*] Using specified target: {ip}{Colors.RESET}")
    else:
        print(f"{Colors.CYAN}[*] Detecting public IP...{Colors.RESET}")
        ip = auditor.get_public_ip()
        if not ip:
            print(f"{Colors.RED}[!] Could not detect public IP{Colors.RESET}")
            sys.exit(1)
        print(f"{Colors.GREEN}[+] Public IP: {ip}{Colors.RESET}")

    # Check if behind CGNAT
    if ip.startswith(('100.64.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
                      '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                      '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.',
                      '192.168.')):
        print(f"{Colors.YELLOW}[!] Warning: Detected private/CGNAT IP. External scan may not work.{Colors.RESET}")

    # Scan ports
    results = auditor.scan_common_ports(ip, quick=args.quick)

    # Shodan lookup
    shodan_data = None
    if args.shodan and shodan_key:
        print(f"{Colors.CYAN}[*] Querying Shodan...{Colors.RESET}")
        shodan_data = auditor.shodan_lookup(ip)

    # Compare with internal scan if provided
    if args.compare:
        print(f"{Colors.CYAN}[*] Comparing with internal scan...{Colors.RESET}")
        comparison = auditor.compare_with_internal(results, args.compare)

    # Generate output
    if args.json:
        output = json.dumps({
            'ip': ip,
            'timestamp': datetime.now().isoformat(),
            'open_ports': results,
            'shodan': shodan_data,
        }, indent=2)
    else:
        output = auditor.generate_report(ip, results, shodan_data)

    print(output)

    # Save if requested
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"\n{Colors.GREEN}[+] Report saved to {args.output}{Colors.RESET}")


if __name__ == '__main__':
    main()
