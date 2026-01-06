"""Main network scanner orchestrator"""

import socket
import ipaddress
import sys
from contextlib import closing
from datetime import datetime

from ..colors import Colors, safe_print
from .models import HostInfo
from .ports import COMMON_PORTS, EXTENDED_PORTS, parse_port_spec
from .discovery import HostDiscovery
from .port_scanner import PortScanner
from .reporter import ReportGenerator


class NetworkScanner:
    """Optimized network scanner with parallel execution"""

    def __init__(self, args):
        self.args = args
        self.network = None
        self.local_ip = None
        self.results: list[HostInfo] = []
        self.start_time = None
        self.ports = self._get_port_list()

        # Initialize components
        self.discovery = HostDiscovery(timeout=args.timeout, verbose=args.verbose)
        self.port_scanner = PortScanner(
            timeout=args.timeout,
            grab_banners=args.banner,
            verbose=args.verbose
        )
        self.reporter = ReportGenerator(output_dir=args.output_dir)

        # Disable colors if needed
        if not sys.stdout.isatty() or args.no_color:
            Colors.disable()

    def _get_port_list(self) -> list[int]:
        """Get list of ports to scan based on arguments"""
        if self.args.ports:
            return parse_port_spec(self.args.ports)
        elif self.args.all_ports:
            return list(range(1, 65536))
        elif self.args.extended:
            return sorted(EXTENDED_PORTS.keys())
        else:
            return sorted(COMMON_PORTS.keys())

    def get_local_ip(self) -> str:
        """Get the local IP address of this machine"""
        try:
            with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except OSError as e:
            safe_print(f"{Colors.RED}[-] Error getting local IP: {e}{Colors.RESET}")
            return "127.0.0.1"

    def determine_network(self) -> ipaddress.IPv4Network:
        """Determine target network from arguments or local IP"""
        if self.args.target:
            try:
                if '/' in self.args.target:
                    return ipaddress.IPv4Network(self.args.target, strict=False)
                else:
                    return ipaddress.IPv4Network(f"{self.args.target}/32", strict=False)
            except ValueError as e:
                safe_print(f"{Colors.RED}[-] Invalid target: {e}{Colors.RESET}")
                sys.exit(1)
        else:
            self.local_ip = self.get_local_ip()
            network_prefix = '.'.join(self.local_ip.split('.')[:-1]) + '.0/24'
            return ipaddress.IPv4Network(network_prefix, strict=False)

    def _port_scan_callback(self, current: int, total: int, host: HostInfo):
        """Callback for port scan progress"""
        safe_print(f"{Colors.BLUE}[{current}/{total}] Scanning {host.ip}...{Colors.RESET}")

        if host.open_ports:
            for port in host.open_ports:
                version_info = f" ({port.version})" if port.version else ""
                banner_info = ""
                if port.banner and not port.version:
                    short = port.banner[:50].replace('\n', ' ')
                    banner_info = f" [{short}]"
                safe_print(f"  {Colors.GREEN}✓{Colors.RESET} Port {port.port:<6} {port.service}{version_info}{banner_info}")
        elif not self.args.quiet:
            safe_print(f"  {Colors.YELLOW}○{Colors.RESET} No open ports found")

    def run(self):
        """Execute the full scan"""
        self.start_time = datetime.now()

        # Print banner
        safe_print(f"\n{Colors.BOLD}{Colors.BLUE}╔══════════════════════════════════════════════════════════════╗{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}║        Advanced Network Reconnaissance Tool v2.0              ║{Colors.RESET}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}╚══════════════════════════════════════════════════════════════╝{Colors.RESET}\n")

        safe_print(f"{Colors.CYAN}[*] Started at: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
        safe_print(f"{Colors.CYAN}[*] Output directory: {self.args.output_dir}{Colors.RESET}")

        # Determine target network
        self.network = self.determine_network()
        self.local_ip = self.get_local_ip()

        safe_print(f"{Colors.CYAN}[*] Local IP: {self.local_ip}{Colors.RESET}")
        safe_print(f"{Colors.CYAN}[*] Target: {self.network}{Colors.RESET}")
        safe_print(f"{Colors.CYAN}[*] Ports to scan: {len(self.ports)}{Colors.RESET}\n")

        # Get IP list
        if self.network.num_addresses <= 2:
            ip_list = [str(self.network.network_address)]
        else:
            ip_list = [str(ip) for ip in self.network.hosts()]

        total_hosts = len(ip_list)
        safe_print(f"{Colors.YELLOW}[*] Scanning {self.network} ({total_hosts} hosts)...{Colors.RESET}")

        # Phase 1: Host discovery
        hosts = self.discovery.discover_hosts(
            ip_list,
            threads=self.args.threads,
            quiet=self.args.quiet
        )

        if not hosts:
            safe_print(f"{Colors.YELLOW}[!] No active hosts found.{Colors.RESET}")
            return

        safe_print(f"\n{Colors.GREEN}[+] Discovered {len(hosts)} active hosts{Colors.RESET}\n")

        # Sort by IP
        hosts.sort(key=lambda x: ipaddress.IPv4Address(x.ip))

        # Phase 2: Gather host info (hostname, MAC) in parallel
        safe_print(f"{Colors.YELLOW}[*] Gathering device information...{Colors.RESET}\n")
        hosts = self.discovery.gather_host_info(hosts, threads=50)

        if not self.args.quiet:
            for host in hosts:
                safe_print(
                    f"{Colors.GREEN}[+] {host.ip:<15} "
                    f"{host.hostname:<30} "
                    f"{host.mac:<18} "
                    f"{host.os_guess}{Colors.RESET}"
                )

        # Phase 3: Port scanning
        if not self.args.skip_ports:
            safe_print(f"\n{Colors.YELLOW}[*] Scanning {len(self.ports)} ports on {len(hosts)} hosts...{Colors.RESET}\n")
            hosts = self.port_scanner.scan_hosts(
                hosts, self.ports,
                max_workers=50,
                callback=self._port_scan_callback if not self.args.quiet else None
            )

        self.results = hosts

        # Phase 4: Generate reports
        safe_print(f"\n{Colors.YELLOW}[*] Generating reports...{Colors.RESET}")
        elapsed = (datetime.now() - self.start_time).total_seconds()
        txt_file, json_file = self.reporter.generate(
            hosts=hosts,
            network=str(self.network),
            ports_scanned=len(self.ports),
            duration_seconds=elapsed,
            include_banners=self.args.banner
        )

        # Print summary
        total_open_ports = sum(len(h.open_ports) for h in hosts)

        safe_print(f"\n{Colors.BOLD}{Colors.BLUE}{'═' * 65}{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[✓] Scan Complete!{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Active hosts: {len(hosts)}{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Total open ports: {total_open_ports}{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Duration: {elapsed:.2f}s{Colors.RESET}")
        safe_print(f"{Colors.GREEN}[+] Reports saved:{Colors.RESET}")
        safe_print(f"    • {txt_file}")
        safe_print(f"    • {json_file}")
        safe_print(f"{Colors.BOLD}{Colors.BLUE}{'═' * 65}{Colors.RESET}\n")
