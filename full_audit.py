#!/usr/bin/env python3
"""
Full Network Security Audit v2.2
Unified tool: scan → fingerprint → credentials → external → correlate
"""

import argparse
import json
import os
import sys
import glob
from datetime import datetime

# Add lib to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.colors import Colors, safe_print


class FullAuditor:
    """Orchestrates complete network security audit"""

    def __init__(self, args):
        self.args = args
        self.start_time = datetime.now()
        self.results = {
            'scan': None,
            'credentials': None,
            'external': None,
            'correlation': None,
            'vulnerabilities': [],
        }

    def run(self):
        """Run the complete audit"""
        self.print_banner()

        # Phase 1: Network Discovery & Port Scan
        safe_print(f"\n{Colors.BOLD}{Colors.CYAN}[*] Phase 1: Network Discovery & Port Scan{Colors.RESET}")
        scan_file = self.run_network_scan()
        if not scan_file:
            safe_print(f"{Colors.RED}[!] Network scan failed{Colors.RESET}")
            return

        # Load scan results
        with open(scan_file, 'r') as f:
            self.results['scan'] = json.load(f)

        host_count = len(self.results['scan'].get('hosts', []))
        port_count = sum(len(h.get('open_ports', [])) for h in self.results['scan'].get('hosts', []))
        safe_print(f"    └─ Found {host_count} hosts, {port_count} open ports")

        # Phase 2: Service Fingerprinting (done during scan)
        safe_print(f"\n{Colors.BOLD}{Colors.CYAN}[*] Phase 2: Service Fingerprinting{Colors.RESET}")
        services = self.count_fingerprinted_services()
        safe_print(f"    └─ Identified {services} services")

        # Phase 3: Credential & Service Audit
        if not self.args.skip_credentials:
            safe_print(f"\n{Colors.BOLD}{Colors.CYAN}[*] Phase 3: Credential & Service Audit{Colors.RESET}")
            cred_file = self.run_credential_audit(scan_file)
            if cred_file:
                with open(cred_file, 'r') as f:
                    self.results['credentials'] = json.load(f)
                findings = len(self.results['credentials'].get('findings', []))
                critical = sum(1 for f in self.results['credentials'].get('findings', [])
                               if f.get('severity') == 'critical')
                safe_print(f"    └─ {findings} findings ({critical} critical)")
        else:
            safe_print(f"\n{Colors.YELLOW}[*] Phase 3: Credential Audit (skipped){Colors.RESET}")

        # Phase 4: Vulnerability Matching
        safe_print(f"\n{Colors.BOLD}{Colors.CYAN}[*] Phase 4: Vulnerability Matching{Colors.RESET}")
        vuln_count = self.check_vulnerabilities()
        safe_print(f"    └─ {vuln_count} hosts with known CVEs")

        # Phase 5: External Exposure Check
        if not self.args.skip_external:
            safe_print(f"\n{Colors.BOLD}{Colors.CYAN}[*] Phase 5: External Exposure Check{Colors.RESET}")
            self.results['external'] = self.run_external_audit()
            if self.results['external']:
                ext_ports = len(self.results['external'].get('open_ports', {}))
                safe_print(f"    └─ {ext_ports} ports exposed externally")
        else:
            safe_print(f"\n{Colors.YELLOW}[*] Phase 5: External Exposure (skipped){Colors.RESET}")

        # Phase 6: Correlation
        if self.results['external'] and not self.args.skip_external:
            safe_print(f"\n{Colors.BOLD}{Colors.CYAN}[*] Phase 6: Internal ↔ External Correlation{Colors.RESET}")
            self.results['correlation'] = self.correlate_exposure()
            mapped = len(self.results['correlation'].get('mapped', {}))
            safe_print(f"    └─ Mapped {mapped} external → internal services")

        # Generate unified report
        self.generate_summary()

    def print_banner(self):
        """Print banner"""
        safe_print(f"\n{Colors.BOLD}{Colors.BLUE}╔══════════════════════════════════════════════════════════════╗{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}║            Full Network Security Audit v2.2                   ║{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}╚══════════════════════════════════════════════════════════════╝{Colors.RESET}")
        safe_print(f"\n{Colors.CYAN}[*] Started at: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
        if self.args.target:
            safe_print(f"{Colors.CYAN}[*] Target: {self.args.target}{Colors.RESET}")

    def run_network_scan(self):
        """Run the network scanner"""
        import subprocess

        cmd = ['python3', 'recon_advanced_v2.py', '--banner', '--extended']
        if self.args.target:
            cmd.extend(['-t', self.args.target])
        if self.args.timeout:
            cmd.extend(['--timeout', str(self.args.timeout)])

        try:
            result = subprocess.run(cmd, capture_output=False, text=True)

            # Find the latest scan file
            scan_files = glob.glob('output/scan_*.json')
            if scan_files:
                return max(scan_files, key=os.path.getctime)
        except Exception as e:
            safe_print(f"{Colors.RED}[!] Scan error: {e}{Colors.RESET}")

        return None

    def run_credential_audit(self, scan_file):
        """Run the credential auditor"""
        import subprocess

        cmd = ['python3', 'credential_audit.py', '-i', scan_file]
        if self.args.threads:
            cmd.extend(['-T', str(self.args.threads)])

        try:
            result = subprocess.run(cmd, capture_output=False, text=True)

            # Find the latest audit file
            audit_files = glob.glob('output/audit_report_*.json')
            if audit_files:
                return max(audit_files, key=os.path.getctime)
        except Exception as e:
            safe_print(f"{Colors.RED}[!] Credential audit error: {e}{Colors.RESET}")

        return None

    def run_external_audit(self):
        """Run external exposure check"""
        try:
            from external_audit import ExternalExposureAuditor

            auditor = ExternalExposureAuditor(timeout=self.args.timeout or 3.0)
            public_ip = auditor.get_public_ip()
            if not public_ip:
                safe_print(f"{Colors.YELLOW}    └─ Could not detect public IP{Colors.RESET}")
                return None

            safe_print(f"    └─ Public IP: {public_ip}")
            results = auditor.scan_common_ports(public_ip, quick=True)

            return {
                'public_ip': public_ip,
                'open_ports': results,
            }
        except Exception as e:
            safe_print(f"{Colors.RED}[!] External audit error: {e}{Colors.RESET}")
            return None

    def count_fingerprinted_services(self):
        """Count services that were fingerprinted"""
        count = 0
        for host in self.results['scan'].get('hosts', []):
            for port in host.get('open_ports', []):
                if port.get('version') or port.get('banner'):
                    count += 1
        return count

    def check_vulnerabilities(self):
        """Check for known vulnerable versions using the vulnerability module"""
        from lib.vulnerability import VulnerabilityMatcher

        matcher = VulnerabilityMatcher()
        hosts = self.results['scan'].get('hosts', [])
        vulns = matcher.check_hosts(hosts)

        vuln_hosts = set()
        for vuln in vulns:
            vuln_hosts.add(vuln.host)
            self.results['vulnerabilities'].append({
                'host': vuln.host,
                'port': vuln.port,
                'service': vuln.service,
                'version': vuln.detected_version,
                'cve': vuln.cve,
                'description': vuln.description,
                'severity': vuln.severity,
            })

        return len(vuln_hosts)

    def correlate_exposure(self):
        """Correlate external ports with internal services"""
        correlation = {
            'mapped': {},
            'internal_only': [],
            'warnings': [],
        }

        if not self.results['external']:
            return correlation

        external_ports = self.results['external'].get('open_ports', {})
        internal_hosts = self.results['scan'].get('hosts', [])

        # Track what's exposed internally
        internal_services = {}
        for host in internal_hosts:
            for port in host.get('open_ports', []):
                port_num = port.get('port')
                if port_num not in internal_services:
                    internal_services[port_num] = []
                internal_services[port_num].append({
                    'ip': host.get('ip'),
                    'hostname': host.get('hostname'),
                    'service': port.get('service'),
                    'version': port.get('version'),
                })

        # Map external to internal
        for ext_port in external_ports:
            if ext_port in internal_services:
                # Found matching internal service
                internal = internal_services[ext_port]
                correlation['mapped'][ext_port] = {
                    'internal_hosts': internal,
                    'count': len(internal),
                }
            else:
                # External port with no matching internal service
                correlation['warnings'].append({
                    'port': ext_port,
                    'message': f'External port {ext_port} has no matching internal service',
                })

        # Find internal-only services (high-risk ports)
        high_risk_ports = {22, 23, 3306, 5432, 6379, 27017, 445, 139, 2049}
        for port_num, hosts in internal_services.items():
            if port_num in high_risk_ports and port_num not in external_ports:
                correlation['internal_only'].append({
                    'port': port_num,
                    'hosts': len(hosts),
                })

        return correlation

    def generate_summary(self):
        """Generate final summary"""
        duration = (datetime.now() - self.start_time).total_seconds()

        safe_print(f"\n{Colors.BOLD}{Colors.BLUE}{'═' * 65}{Colors.RESET}")
        safe_print(f"{Colors.BOLD}SUMMARY{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}{'═' * 65}{Colors.RESET}")

        # Stats
        host_count = len(self.results['scan'].get('hosts', []))
        port_count = sum(len(h.get('open_ports', [])) for h in self.results['scan'].get('hosts', []))

        safe_print(f"Hosts scanned:     {host_count}")
        safe_print(f"Open ports:        {port_count}")

        if self.results['credentials']:
            findings = self.results['credentials'].get('findings', [])
            critical = sum(1 for f in findings if f.get('severity') == 'critical')
            high = sum(1 for f in findings if f.get('severity') == 'high')
            safe_print(f"Credential issues: {len(findings)} ({critical} critical, {high} high)")

        if self.results['vulnerabilities']:
            safe_print(f"Vulnerabilities:   {len(self.results['vulnerabilities'])} known CVEs")

        if self.results['external']:
            ext_ports = len(self.results['external'].get('open_ports', {}))
            safe_print(f"External exposure: {ext_ports} ports")

        # Top risks
        safe_print(f"\n{Colors.BOLD}Top Risks:{Colors.RESET}")
        risks = self._collect_top_risks()
        for i, risk in enumerate(risks[:5], 1):
            color = Colors.RED if risk['severity'] == 'critical' else Colors.YELLOW
            safe_print(f"  {i}. {color}[{risk['severity'].upper()}]{Colors.RESET} {risk['message']}")

        if not risks:
            safe_print(f"  {Colors.GREEN}No critical issues found{Colors.RESET}")

        # Exposure correlation
        if self.results['correlation']:
            self._print_correlation()

        safe_print(f"\n{Colors.BOLD}Duration:{Colors.RESET} {duration:.1f} seconds")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}{'═' * 65}{Colors.RESET}\n")

    def _collect_top_risks(self):
        """Collect and prioritize top risks"""
        risks = []

        # From credentials
        if self.results['credentials']:
            for finding in self.results['credentials'].get('findings', []):
                risks.append({
                    'severity': finding.get('severity', 'medium'),
                    'message': f"{finding.get('host')}:{finding.get('port')} - {finding.get('description', 'Security issue')}",
                })

        # From vulnerabilities
        for vuln in self.results['vulnerabilities']:
            risks.append({
                'severity': vuln.get('severity', 'high'),
                'message': f"{vuln['host']}:{vuln['port']} - {vuln['cve']}: {vuln['description']}",
            })

        # Sort by severity
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        risks.sort(key=lambda x: severity_order.get(x['severity'], 4))

        return risks

    def _print_correlation(self):
        """Print exposure correlation"""
        corr = self.results['correlation']

        if corr.get('mapped'):
            safe_print(f"\n{Colors.BOLD}External → Internal Mapping:{Colors.RESET}")
            for port, info in corr['mapped'].items():
                hosts = info['internal_hosts']
                if hosts:
                    first = hosts[0]
                    safe_print(f"  Port {port} → {first['ip']} ({first.get('hostname', 'unknown')}) - {first.get('service', 'unknown')}")

        if corr.get('internal_only'):
            safe_print(f"\n{Colors.GREEN}Correctly Internal-Only (not exposed):{Colors.RESET}")
            for item in corr['internal_only'][:5]:
                safe_print(f"  ✓ Port {item['port']} - {item['hosts']} internal hosts")


def main():
    parser = argparse.ArgumentParser(
        description='Full Network Security Audit - scan, test credentials, check exposure'
    )
    parser.add_argument('-t', '--target', help='Target network (e.g., 192.168.1.0/24)')
    parser.add_argument('-T', '--threads', type=int, default=10, help='Parallel threads')
    parser.add_argument('--timeout', type=float, default=3.0, help='Connection timeout')
    parser.add_argument('--skip-credentials', action='store_true', help='Skip credential testing')
    parser.add_argument('--skip-external', action='store_true', help='Skip external exposure check')
    parser.add_argument('--udp', action='store_true', help='Include UDP scanning (slower)')

    args = parser.parse_args()

    try:
        auditor = FullAuditor(args)
        auditor.run()
    except KeyboardInterrupt:
        safe_print(f"\n{Colors.YELLOW}[!] Audit interrupted{Colors.RESET}")
        sys.exit(1)


if __name__ == '__main__':
    main()
