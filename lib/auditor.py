"""Main credential auditor class"""

import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Optional

from .colors import Colors, safe_print
from .findings import Finding, AuditResult
from .credentials import DEFAULT_CREDENTIALS, WEB_CREDENTIALS, VULNERABLE_VERSIONS, SNMP_COMMUNITIES
from .testers.ssh import SSHTester
from .testers.database import (
    MySQLTester, PostgreSQLTester, RedisTester, MongoDBTester,
    MySQLEnumerator, PostgreSQLEnumerator
)
from .testers.network import FTPTester, TelnetTester
from .testers.web import WebAuthTester
from .testers.smb import SMBTester, NetBIOSTester
from .testers.enumeration import SNMPTester, DNSTester, RPCTester, NFSTester
from .testers.fingerprint import WebFingerprinter


class CredentialAuditor:
    """Audit network hosts for default credentials and vulnerabilities"""

    def __init__(self, args):
        self.args = args
        self.results: list[AuditResult] = []
        self.scan_data = None

        # Initialize testers
        self.ssh_tester = SSHTester(timeout=args.timeout, verbose=args.verbose)
        self.mysql_tester = MySQLTester(timeout=args.timeout, verbose=args.verbose)
        self.postgres_tester = PostgreSQLTester(timeout=args.timeout, verbose=args.verbose)
        self.redis_tester = RedisTester(timeout=args.timeout)
        self.mongodb_tester = MongoDBTester(timeout=args.timeout, verbose=args.verbose)
        self.ftp_tester = FTPTester(timeout=args.timeout)
        self.telnet_tester = TelnetTester(timeout=args.timeout)
        self.web_tester = WebAuthTester(timeout=args.timeout)

        # New testers
        self.smb_tester = SMBTester(timeout=args.timeout, verbose=args.verbose)
        self.netbios_tester = NetBIOSTester(timeout=args.timeout)
        self.snmp_tester = SNMPTester(timeout=args.timeout, verbose=args.verbose)
        self.dns_tester = DNSTester(timeout=args.timeout, verbose=args.verbose)
        self.rpc_tester = RPCTester(timeout=args.timeout)

        # Database enumerators
        self.mysql_enum = MySQLEnumerator(timeout=args.timeout)
        self.postgres_enum = PostgreSQLEnumerator(timeout=args.timeout)

        # Web fingerprinter
        self.fingerprinter = WebFingerprinter(timeout=args.timeout)

        if not sys.stdout.isatty() or args.no_color:
            Colors.disable()

    def load_scan_results(self, json_path: str) -> dict:
        """Load results from recon_advanced_v2.py JSON output"""
        try:
            with open(json_path, 'r') as f:
                data = json.load(f)
            safe_print(f"{Colors.GREEN}[+] Loaded scan data: {len(data.get('hosts', []))} hosts{Colors.RESET}")
            return data
        except FileNotFoundError:
            safe_print(f"{Colors.RED}[-] File not found: {json_path}{Colors.RESET}")
            sys.exit(1)
        except json.JSONDecodeError as e:
            safe_print(f"{Colors.RED}[-] Invalid JSON: {e}{Colors.RESET}")
            sys.exit(1)

    def check_version_vulnerabilities(self, service: str, version: Optional[str]) -> list:
        """Check if a service version has known vulnerabilities"""
        if not version:
            return []

        vulnerabilities = []
        version_lower = version.lower()

        for svc_name, vulns in VULNERABLE_VERSIONS.items():
            if svc_name in version_lower:
                for vuln_version, cve, description in vulns:
                    if vuln_version.startswith('<'):
                        pass  # Would need proper version comparison
                    elif vuln_version in version:
                        vulnerabilities.append((cve, description))

        return vulnerabilities

    def detect_web_service(self, hostname: str, banner: Optional[str], ip: str = None, port: int = None) -> Optional[str]:
        """Detect web service type from hostname, banner, or active fingerprinting"""
        hostname_lower = (hostname or '').lower()
        banner_lower = (banner or '').lower()

        # High-confidence hostname patterns (unique service names)
        service_patterns = {
            'zabbix': 'zabbix',
            'pihole': 'pihole',
            'pi-hole': 'pihole',
            'unifi': 'unifi',
            'grafana': 'grafana',
            'nextcloud': 'nextcloud',
            'gitea': 'gitea',
            'idrac': 'idrac',
            'keycloak': 'keycloak',
            'homeassistant': 'homeassistant',
            'home-assistant': 'homeassistant',
            'nginxproxy': 'nginx_proxy_manager',
            'nginx-proxy': 'nginx_proxy_manager',
            'portainer': 'portainer',
            'proxmox': 'proxmox',
            'truenas': 'truenas',
            'synology': 'synology',
            'qnap': 'qnap',
            'immich': 'immich',
            'uptimekuma': 'uptimekuma',
            'uptime-kuma': 'uptimekuma',
            'gl-ax': 'glinet',
            'gl-inet': 'glinet',
            'diskstation': 'synology',
            'canon': 'canon',
            'sonarr': 'sonarr',
            'radarr': 'radarr',
            'prowlarr': 'prowlarr',
            'lidarr': 'lidarr',
            'jellyfin': 'jellyfin',
            'plex': 'plex',
            'unraid': 'unraid',
        }

        # Check hostname patterns
        for pattern, service in service_patterns.items():
            if pattern in hostname_lower or pattern in banner_lower:
                return service

        # Check banner for specific signatures
        if 'hp' in banner_lower and ('printer' in banner_lower or 'officejet' in banner_lower or 'laserjet' in banner_lower):
            return 'hp_printer'

        # Active fingerprinting - probe the service to identify it
        if ip and port:
            detected = self.fingerprinter.fingerprint(ip, port)
            if detected:
                # Map fingerprint names to credential test names
                fingerprint_to_service = {
                    'uptime_kuma': 'uptimekuma',
                    'nginx_proxy_manager': 'nginx_proxy_manager',
                    'code_server': 'code_server',
                }
                return fingerprint_to_service.get(detected, detected)

        return None

    def audit_web_service(self, ip: str, port: int, service_type: str, result: AuditResult):
        """Audit a detected web service for default credentials"""
        credentials = WEB_CREDENTIALS.get(service_type, [])

        if not credentials:
            return

        if not self.args.quiet:
            safe_print(f"{Colors.MAGENTA}[*] Testing {service_type} web login on {ip}:{port}...{Colors.RESET}")

        test_func = self.web_tester.get_test_function(service_type)

        for username, password in credentials:
            if username is None and password is None:
                no_auth, details = self.web_tester.test_no_auth_web(ip, port)
                if no_auth:
                    finding = Finding(
                        host=ip, port=port, service=service_type,
                        finding_type='no_auth', severity='critical',
                        details=details
                    )
                    result.findings.append(finding)
                    safe_print(
                        f"{Colors.RED}[!] CRITICAL: {ip}:{port} ({service_type}) - "
                        f"No authentication required!{Colors.RESET}"
                    )
                continue

            try:
                if test_func(ip, port, username or '', password or ''):
                    pwd_display = password if password else '(empty)'
                    user_display = username if username else '(none)'
                    finding = Finding(
                        host=ip, port=port, service=service_type,
                        finding_type='web_default_cred', severity='critical',
                        details=f"Default web credentials work: {user_display}:{pwd_display}",
                        username=username, password=password
                    )
                    result.findings.append(finding)
                    safe_print(
                        f"{Colors.RED}[!] CRITICAL: {ip}:{port} ({service_type}) - "
                        f"Default web credentials: {user_display}:{pwd_display}{Colors.RESET}"
                    )
                    break
            except Exception:
                pass

    def audit_host(self, host_data: dict) -> AuditResult:
        """Audit a single host for weak credentials"""
        ip = host_data['ip']
        hostname = host_data.get('hostname', 'Unknown')
        open_ports = host_data.get('open_ports', [])

        result = AuditResult(ip=ip, hostname=hostname)

        for port_info in open_ports:
            port = port_info['port']
            service = port_info.get('service', '').lower()
            version = port_info.get('version')
            banner = port_info.get('banner')

            # Test SSH
            if 'ssh' in service:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing SSH on {ip}:{port}...{Colors.RESET}")
                for username, password in DEFAULT_CREDENTIALS.get('ssh', []):
                    try:
                        if self.ssh_tester.test(ip, port, username, password):
                            result.findings.append(Finding(
                                host=ip, port=port, service=service,
                                finding_type='weak_credential', severity='critical',
                                details=f"Default credentials work: {username}:{password}",
                                username=username, password=password
                            ))
                            safe_print(
                                f"{Colors.RED}[!] CRITICAL: {ip}:{port} (SSH) - "
                                f"Default credentials: {username}:{password}{Colors.RESET}"
                            )
                            break
                    except Exception:
                        pass

            # Test FTP
            if 'ftp' in service:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing FTP on {ip}:{port}...{Colors.RESET}")
                for username, password in DEFAULT_CREDENTIALS.get('ftp', []):
                    try:
                        if self.ftp_tester.test(ip, port, username, password):
                            result.findings.append(Finding(
                                host=ip, port=port, service=service,
                                finding_type='weak_credential', severity='critical',
                                details=f"Default credentials work: {username}:{password}",
                                username=username, password=password
                            ))
                            safe_print(
                                f"{Colors.RED}[!] CRITICAL: {ip}:{port} (FTP) - "
                                f"Default credentials: {username}:{password}{Colors.RESET}"
                            )
                            break
                    except Exception:
                        pass

            # Test MySQL
            if 'mysql' in service:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing MySQL on {ip}:{port}...{Colors.RESET}")
                for username, password in DEFAULT_CREDENTIALS.get('mysql', []):
                    try:
                        if self.mysql_tester.test(ip, port, username, password):
                            result.findings.append(Finding(
                                host=ip, port=port, service=service,
                                finding_type='weak_credential', severity='critical',
                                details=f"Default credentials work: {username}:{password}",
                                username=username, password=password
                            ))
                            safe_print(
                                f"{Colors.RED}[!] CRITICAL: {ip}:{port} (MySQL) - "
                                f"Default credentials: {username}:{password}{Colors.RESET}"
                            )
                            break
                    except Exception:
                        pass

            # Test PostgreSQL
            if 'postgresql' in service:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing PostgreSQL on {ip}:{port}...{Colors.RESET}")
                for username, password in DEFAULT_CREDENTIALS.get('postgresql', []):
                    try:
                        if self.postgres_tester.test(ip, port, username, password):
                            result.findings.append(Finding(
                                host=ip, port=port, service=service,
                                finding_type='weak_credential', severity='critical',
                                details=f"Default credentials work: {username}:{password}",
                                username=username, password=password
                            ))
                            safe_print(
                                f"{Colors.RED}[!] CRITICAL: {ip}:{port} (PostgreSQL) - "
                                f"Default credentials: {username}:{password}{Colors.RESET}"
                            )
                            break
                    except Exception:
                        pass

            # Test Redis (no-auth) with enumeration
            if 'redis' in service:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing Redis on {ip}:{port}...{Colors.RESET}")
                if self.redis_tester.test_no_auth(ip, port):
                    # Enumerate Redis data
                    enum_result = self.redis_tester.enumerate(ip, port)
                    details = 'Redis accessible without authentication'
                    if enum_result.get('dbsize', 0) > 0:
                        details += f" | Keys: {enum_result['dbsize']}"
                    if enum_result.get('sample_keys'):
                        details += f" | Sample: {', '.join(enum_result['sample_keys'][:5])}"
                    if enum_result.get('dangerous_configs'):
                        details += f" | Dangerous: {', '.join(enum_result['dangerous_configs'])}"

                    result.findings.append(Finding(
                        host=ip, port=port, service=service,
                        finding_type='no_auth', severity='high',
                        details=details
                    ))
                    safe_print(f"{Colors.RED}[!] HIGH: {ip}:{port} - Redis has no authentication{Colors.RESET}")
                    if enum_result.get('dbsize', 0) > 0:
                        safe_print(f"{Colors.YELLOW}    └─ Contains {enum_result['dbsize']} keys{Colors.RESET}")

            # Test MongoDB (no-auth) with enumeration
            if 'mongodb' in service or 'mongo' in service:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing MongoDB on {ip}:{port}...{Colors.RESET}")
                if self.mongodb_tester.test_no_auth(ip, port):
                    # Enumerate MongoDB data
                    enum_result = self.mongodb_tester.enumerate(ip, port)
                    details = 'MongoDB accessible without authentication'
                    if enum_result.get('server_info', {}).get('version'):
                        details += f" | Version: {enum_result['server_info']['version']}"
                    if enum_result.get('databases'):
                        db_summary = []
                        for db in enum_result['databases'][:3]:
                            coll_count = len(db.get('collections', []))
                            db_summary.append(f"{db['name']}({coll_count} colls)")
                        details += f" | DBs: {', '.join(db_summary)}"

                    result.findings.append(Finding(
                        host=ip, port=port, service=service,
                        finding_type='no_auth', severity='high',
                        details=details
                    ))
                    safe_print(f"{Colors.RED}[!] HIGH: {ip}:{port} - MongoDB has no authentication{Colors.RESET}")
                    if enum_result.get('databases'):
                        safe_print(f"{Colors.YELLOW}    └─ Databases: {', '.join(db['name'] for db in enum_result['databases'])}{Colors.RESET}")

            # Test SMB
            if 'smb' in service or port == 445:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing SMB on {ip}:{port}...{Colors.RESET}")

                # Test null session
                if self.smb_tester.test_null_session(ip, port):
                    smb_enum = self.smb_tester.enumerate_shares(ip, port)
                    details = 'SMB null session allowed'
                    if smb_enum.get('shares'):
                        readable = [s['name'] for s in smb_enum['shares'] if s.get('readable')]
                        if readable:
                            details += f" | Readable shares: {', '.join(readable)}"

                    result.findings.append(Finding(
                        host=ip, port=port, service='smb',
                        finding_type='null_session', severity='high',
                        details=details
                    ))
                    safe_print(f"{Colors.RED}[!] HIGH: {ip}:{port} - SMB null session allowed{Colors.RESET}")
                    if smb_enum.get('shares'):
                        safe_print(f"{Colors.YELLOW}    └─ Shares: {', '.join(s['name'] for s in smb_enum['shares'])}{Colors.RESET}")
                else:
                    # Test default credentials
                    for username, password in DEFAULT_CREDENTIALS.get('smb', []):
                        if username == '' and password == '':
                            continue  # Already tested null session
                        try:
                            if self.smb_tester.test_credentials(ip, port, username, password):
                                result.findings.append(Finding(
                                    host=ip, port=port, service='smb',
                                    finding_type='weak_credential', severity='critical',
                                    details=f"Default credentials work: {username}:{password}",
                                    username=username, password=password
                                ))
                                safe_print(
                                    f"{Colors.RED}[!] CRITICAL: {ip}:{port} (SMB) - "
                                    f"Default credentials: {username}:{password}{Colors.RESET}"
                                )
                                break
                        except Exception:
                            pass

            # Test NetBIOS
            if 'netbios' in service or port == 139:
                netbios_info = self.netbios_tester.query_name(ip)
                if netbios_info.get('computer_name') or netbios_info.get('workgroup'):
                    if self.args.verbose:
                        safe_print(
                            f"{Colors.CYAN}[*] {ip} NetBIOS: {netbios_info.get('computer_name', '?')} "
                            f"/ {netbios_info.get('workgroup', '?')}{Colors.RESET}"
                        )

            # Test RPC
            if 'rpc' in service or port == 111:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Enumerating RPC on {ip}:{port}...{Colors.RESET}")
                rpc_result = self.rpc_tester.enumerate_services(ip, port)
                if rpc_result.get('services'):
                    # Check for NFS
                    nfs_services = [s for s in rpc_result['services'] if s.get('program_name') == 'nfs']
                    if nfs_services:
                        result.findings.append(Finding(
                            host=ip, port=port, service='rpc',
                            finding_type='service_exposure', severity='medium',
                            details=f"NFS service exposed via RPC | Programs: {len(rpc_result['services'])}"
                        ))
                        safe_print(f"{Colors.YELLOW}[!] MEDIUM: {ip} - NFS service exposed via RPC{Colors.RESET}")

            # Test SNMP
            if 'snmp' in service or port == 161:
                if not self.args.quiet:
                    safe_print(f"{Colors.BLUE}[*] Testing SNMP community strings on {ip}:{port}...{Colors.RESET}")
                for community in SNMP_COMMUNITIES:
                    if self.snmp_tester.test_community(ip, port, community):
                        enum_result = self.snmp_tester.enumerate(ip, port, community)
                        details = f"SNMP community '{community}' accessible"
                        if enum_result.get('system', {}).get('sysDescr'):
                            details += f" | {enum_result['system']['sysDescr'][:50]}"

                        result.findings.append(Finding(
                            host=ip, port=port, service='snmp',
                            finding_type='weak_credential', severity='high',
                            details=details, username=community
                        ))
                        safe_print(f"{Colors.RED}[!] HIGH: {ip}:{port} - SNMP community '{community}' works{Colors.RESET}")
                        if enum_result.get('system', {}).get('sysName'):
                            safe_print(f"{Colors.YELLOW}    └─ System: {enum_result['system']['sysName']}{Colors.RESET}")
                        break

            # Test DNS
            if 'dns' in service or port == 53:
                # Try to detect the domain from hostname
                domain = None
                if hostname and hostname != 'Unknown' and '.' in hostname:
                    parts = hostname.lower().split('.')
                    if len(parts) >= 2:
                        domain = '.'.join(parts[-2:])

                if domain:
                    if not self.args.quiet:
                        safe_print(f"{Colors.BLUE}[*] Testing DNS zone transfer for {domain} on {ip}...{Colors.RESET}")
                    zone_result = self.dns_tester.test_zone_transfer(ip, domain)
                    if zone_result.get('vulnerable'):
                        result.findings.append(Finding(
                            host=ip, port=port, service='dns',
                            finding_type='zone_transfer', severity='high',
                            details=f"DNS zone transfer allowed for {domain} | Records: {len(zone_result['records'])}"
                        ))
                        safe_print(f"{Colors.RED}[!] HIGH: {ip}:{port} - DNS zone transfer allowed for {domain}{Colors.RESET}")

            # Test web services - use active fingerprinting
            if service in ('http', 'https', 'http-proxy', 'https-alt') or port in (80, 443, 8080, 8443, 3000, 5000, 8000, 8081, 8888, 9000, 9090):
                web_service = self.detect_web_service(hostname, banner, ip, port)
                if web_service:
                    if not self.args.quiet:
                        safe_print(f"{Colors.CYAN}[*] Detected {web_service} on {ip}:{port}{Colors.RESET}")
                    self.audit_web_service(ip, port, web_service, result)
                elif self.args.web_all:
                    self.audit_web_service(ip, port, 'generic_router', result)

            # Check for vulnerable versions
            check_version = version or banner
            if check_version:
                vulns = self.check_version_vulnerabilities(service, check_version)
                for cve, description in vulns:
                    result.findings.append(Finding(
                        host=ip, port=port, service=service,
                        finding_type='vulnerable_version', severity='high',
                        details=description, cve=cve
                    ))
                    safe_print(f"{Colors.YELLOW}[!] {ip}:{port} - {cve}: {description}{Colors.RESET}")

        return result

    def generate_report(self) -> tuple:
        """Generate security audit report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_file = os.path.join(self.args.output_dir, f"audit_report_{timestamp}.txt")
        json_file = os.path.join(self.args.output_dir, f"audit_report_{timestamp}.json")

        all_findings = []
        for result in self.results:
            all_findings.extend(result.findings)

        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        all_findings.sort(key=lambda x: severity_order.get(x.severity, 4))

        # Text report
        with open(report_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("NETWORK CREDENTIAL AUDIT REPORT v2.0\n")
            f.write("=" * 80 + "\n")
            f.write(f"Audit Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Hosts Audited: {len(self.results)}\n")
            f.write(f"Total Findings: {len(all_findings)}\n")
            f.write("=" * 80 + "\n\n")

            f.write("SUMMARY BY SEVERITY:\n")
            f.write("-" * 40 + "\n")
            for sev in ['critical', 'high', 'medium', 'low']:
                count = len([finding for finding in all_findings if finding.severity == sev])
                f.write(f"  {sev.upper()}: {count}\n")
            f.write("\n")

            f.write("SUMMARY BY TYPE:\n")
            f.write("-" * 40 + "\n")
            finding_types = set(finding.finding_type for finding in all_findings)
            for ft in finding_types:
                count = len([finding for finding in all_findings if finding.finding_type == ft])
                f.write(f"  {ft}: {count}\n")
            f.write("\n")

            f.write("DETAILED FINDINGS:\n")
            f.write("=" * 80 + "\n\n")

            for finding in all_findings:
                f.write(f"[{finding.severity.upper()}] {finding.host}:{finding.port}\n")
                f.write(f"  Service: {finding.service}\n")
                f.write(f"  Type: {finding.finding_type}\n")
                f.write(f"  Details: {finding.details}\n")
                if finding.cve:
                    f.write(f"  CVE: {finding.cve}\n")
                f.write("\n")

            f.write("=" * 80 + "\n")
            f.write("REMEDIATION RECOMMENDATIONS:\n")
            f.write("=" * 80 + "\n\n")

            if any(f.finding_type in ('weak_credential', 'web_default_cred') for f in all_findings):
                f.write("1. WEAK/DEFAULT CREDENTIALS:\n")
                f.write("   - Change all default passwords immediately\n")
                f.write("   - Use strong, unique passwords (16+ characters)\n")
                f.write("   - Consider key-based authentication for SSH\n")
                f.write("   - Use a password manager for complex passwords\n\n")

            if any(f.finding_type == 'no_auth' for f in all_findings):
                f.write("2. MISSING AUTHENTICATION:\n")
                f.write("   - Enable authentication on all database services\n")
                f.write("   - Bind services to localhost if not needed externally\n")
                f.write("   - Use firewall rules to restrict access\n\n")

            if any(f.finding_type == 'vulnerable_version' for f in all_findings):
                f.write("3. VULNERABLE SOFTWARE:\n")
                f.write("   - Update all software to latest stable versions\n")
                f.write("   - Enable automatic security updates where possible\n\n")

            f.write("=" * 80 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 80 + "\n")

        # JSON report
        json_data = {
            'audit_date': datetime.now().isoformat(),
            'audit_version': '2.0',
            'hosts_audited': len(self.results),
            'total_findings': len(all_findings),
            'summary': {
                'by_severity': {sev: len([f for f in all_findings if f.severity == sev])
                               for sev in ['critical', 'high', 'medium', 'low']},
                'by_type': {ft: len([f for f in all_findings if f.finding_type == ft])
                           for ft in set(f.finding_type for f in all_findings)}
            },
            'findings': [
                {
                    'host': f.host, 'port': f.port, 'service': f.service,
                    'type': f.finding_type, 'severity': f.severity,
                    'details': f.details, 'username': f.username,
                    'password': f.password, 'cve': f.cve,
                }
                for f in all_findings
            ]
        }

        with open(json_file, 'w') as f:
            json.dump(json_data, f, indent=2)

        return report_file, json_file

    def run(self):
        """Execute the credential audit"""
        safe_print(f"\n{Colors.BOLD}{Colors.BLUE}{'=' * 65}{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.CYAN}  Network Credential Audit Tool v2.0{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.CYAN}  Now with Web Application Testing{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}{'=' * 65}{Colors.RESET}\n")

        safe_print(f"{Colors.YELLOW}[!] AUTHORIZED USE ONLY - Only test networks you own{Colors.RESET}\n")

        if not self.web_tester.requests:
            safe_print(f"{Colors.YELLOW}[!] 'requests' module not installed - web testing disabled{Colors.RESET}")
            safe_print(f"{Colors.YELLOW}    Install with: pip install requests{Colors.RESET}\n")

        self.scan_data = self.load_scan_results(self.args.input)
        hosts = self.scan_data.get('hosts', [])

        if not hosts:
            safe_print(f"{Colors.YELLOW}[!] No hosts found in scan data{Colors.RESET}")
            return

        hosts_with_ports = [h for h in hosts if h.get('open_ports')]
        safe_print(f"{Colors.CYAN}[*] Auditing {len(hosts_with_ports)} hosts with open ports{Colors.RESET}")
        safe_print(f"{Colors.CYAN}[*] Using {self.args.threads} parallel threads{Colors.RESET}\n")

        # Parallel host auditing
        with ThreadPoolExecutor(max_workers=self.args.threads) as executor:
            futures = {executor.submit(self.audit_host, host): host for host in hosts_with_ports}
            for future in as_completed(futures):
                try:
                    result = future.result(timeout=60)  # 60 second max per host
                    self.results.append(result)
                except TimeoutError:
                    host = futures[future]
                    safe_print(f"{Colors.YELLOW}[!] Timeout auditing {host.get('ip')} - skipping{Colors.RESET}")
                except Exception as e:
                    if self.args.verbose:
                        host = futures[future]
                        safe_print(f"{Colors.YELLOW}[!] Error auditing {host.get('ip')}: {e}{Colors.RESET}")

        os.makedirs(self.args.output_dir, exist_ok=True)
        txt_report, json_report = self.generate_report()

        total_findings = sum(len(r.findings) for r in self.results)
        critical = sum(1 for r in self.results for f in r.findings if f.severity == 'critical')
        web_findings = sum(1 for r in self.results for f in r.findings if f.finding_type == 'web_default_cred')

        safe_print(f"\n{Colors.BOLD}{Colors.BLUE}{'=' * 65}{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Audit Complete!{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Hosts audited: {len(self.results)}{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Total findings: {total_findings}{Colors.RESET}")
        if critical:
            safe_print(f"{Colors.RED}[!] CRITICAL findings: {critical}{Colors.RESET}")
        if web_findings:
            safe_print(f"{Colors.MAGENTA}[+] Web credential findings: {web_findings}{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Reports saved:{Colors.RESET}")
        safe_print(f"    - {txt_report}")
        safe_print(f"    - {json_report}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}{'=' * 65}{Colors.RESET}\n")
