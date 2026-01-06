#!/usr/bin/env python3
"""
Advanced Network Reconnaissance Tool v2.0
Discovers hosts, scans ports, grabs banners, and detects OS.

Usage: python recon_advanced_v2.py [options]
"""

import argparse
import sys

from lib.scanner.scanner import NetworkScanner
from lib.colors import Colors, safe_print


def main():
    parser = argparse.ArgumentParser(
        description='Advanced Network Reconnaissance Tool v2.0',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                          # Scan local /24 network
  %(prog)s -t 192.168.1.0/24        # Scan specific network
  %(prog)s -t 192.168.1.100         # Scan single host
  %(prog)s -p 22,80,443             # Scan specific ports
  %(prog)s -p 1-1024                # Scan port range
  %(prog)s --extended               # Scan extended port list
  %(prog)s --banner                 # Enable banner grabbing
  %(prog)s -t 10.0.0.0/16 -T 200    # Large network with more threads
        """
    )

    parser.add_argument('-t', '--target',
                        help='Target IP or network (e.g., 192.168.1.0/24)')
    parser.add_argument('-p', '--ports',
                        help='Ports to scan (e.g., "22,80,443" or "1-1024")')
    parser.add_argument('-T', '--threads', type=int, default=100,
                        help='Threads for host discovery (default: 100)')
    parser.add_argument('--timeout', type=float, default=1.0,
                        help='Timeout in seconds (default: 1.0)')
    parser.add_argument('--extended', action='store_true',
                        help='Scan extended port list (~50 ports)')
    parser.add_argument('--all-ports', action='store_true',
                        help='Scan all 65535 ports (slow!)')
    parser.add_argument('--banner', action='store_true',
                        help='Grab service banners')
    parser.add_argument('--skip-ports', action='store_true',
                        help='Host discovery only')
    parser.add_argument('-o', '--output-dir', default='output',
                        help='Output directory (default: output)')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='Minimal output')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show debug info')
    parser.add_argument('--no-color', action='store_true',
                        help='Disable colored output')

    args = parser.parse_args()

    if args.all_ports and args.ports:
        parser.error("Cannot use --all-ports with -p/--ports")

    scanner = NetworkScanner(args)

    try:
        scanner.run()
    except KeyboardInterrupt:
        safe_print(f"\n{Colors.YELLOW}[!] Scan interrupted by user{Colors.RESET}")
        sys.exit(1)
    except Exception as e:
        safe_print(f"{Colors.RED}[-] Error: {e}{Colors.RESET}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
