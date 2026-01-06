#!/usr/bin/env python3
"""
Network Credential Audit Tool v2.0
Tests discovered hosts for default/weak credentials to identify security risks.

IMPORTANT: Only use on networks you own or have explicit authorization to test.
"""

import argparse
import sys

from lib.auditor import CredentialAuditor
from lib.colors import Colors, safe_print


def main():
    parser = argparse.ArgumentParser(
        description='Network Credential Audit Tool v2.0 - Test for default/weak credentials',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -i output/scan_20240101_120000.json
  %(prog)s -i scan.json --timeout 5
  %(prog)s -i scan.json --web-all
  %(prog)s -i scan.json -T 20    # Use 20 parallel threads

Supported Web Services:
  Zabbix, Pi-hole, UniFi, Grafana, Nextcloud, Gitea, iDRAC,
  Keycloak, Nginx Proxy Manager, Portainer, and more.

Required Python packages for full functionality:
  pip install paramiko mysql-connector-python psycopg2-binary pymongo requests
        """
    )

    parser.add_argument('-i', '--input', required=True,
                        help='JSON output file from recon_advanced_v2.py')
    parser.add_argument('-o', '--output-dir', default='output',
                        help='Output directory for reports (default: output)')
    parser.add_argument('-T', '--threads', type=int, default=10,
                        help='Number of parallel threads for host auditing (default: 10)')
    parser.add_argument('--timeout', type=float, default=5.0,
                        help='Connection timeout in seconds (default: 5.0)')
    parser.add_argument('--web-all', action='store_true',
                        help='Test generic web credentials on all HTTP services')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='Quiet mode - only show findings')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Verbose mode - show all connection attempts')
    parser.add_argument('--no-color', action='store_true',
                        help='Disable colored output')

    args = parser.parse_args()

    auditor = CredentialAuditor(args)

    try:
        auditor.run()
    except KeyboardInterrupt:
        safe_print(f"\n{Colors.YELLOW}[!] Audit interrupted{Colors.RESET}")
        sys.exit(1)


if __name__ == '__main__':
    main()
