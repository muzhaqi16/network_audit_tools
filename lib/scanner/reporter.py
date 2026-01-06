"""Report generation for scan results"""

import json
import os
from datetime import datetime
from typing import Tuple

from .models import HostInfo


class ReportGenerator:
    """Generate text and JSON scan reports"""

    def __init__(self, output_dir: str = "output"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate(self, hosts: list[HostInfo], network: str, ports_scanned: int,
                 duration_seconds: float, include_banners: bool = False) -> Tuple[str, str]:
        """Generate both text and JSON reports"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        txt_file = os.path.join(self.output_dir, f"scan_{timestamp}.txt")
        json_file = os.path.join(self.output_dir, f"scan_{timestamp}.json")

        self._write_text_report(txt_file, hosts, network, ports_scanned,
                                duration_seconds, include_banners)
        self._write_json_report(json_file, hosts, network, ports_scanned, duration_seconds)

        return txt_file, json_file

    def _write_text_report(self, filepath: str, hosts: list[HostInfo], network: str,
                           ports_scanned: int, duration: float, include_banners: bool):
        """Write human-readable text report"""
        with open(filepath, 'w') as f:
            # Header
            f.write("=" * 80 + "\n")
            f.write("NETWORK RECONNAISSANCE REPORT v2.0\n")
            f.write("=" * 80 + "\n")
            f.write(f"Scan Date:     {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Target:        {network}\n")
            f.write(f"Ports Scanned: {ports_scanned}\n")
            f.write(f"Active Hosts:  {len(hosts)}\n")
            f.write(f"Scan Duration: {duration:.2f}s\n")
            f.write("=" * 80 + "\n\n")

            # Host details
            for host in hosts:
                f.write("-" * 80 + "\n")
                f.write(f"IP Address:    {host.ip}\n")
                f.write(f"Hostname:      {host.hostname}\n")
                f.write(f"MAC Address:   {host.mac}\n")
                f.write(f"OS Guess:      {host.os_guess} (TTL: {host.ttl})\n")
                f.write(f"Response Time: {host.response_time_ms}ms\n")

                if host.open_ports:
                    f.write(f"Open Ports:    {len(host.open_ports)} port(s) open\n\n")
                    for port in host.open_ports:
                        f.write(f"  └─ Port {port.port:<6} -> {port.service}\n")
                        if port.version:
                            f.write(f"     Version: {port.version}\n")
                        if port.banner and include_banners:
                            f.write(f"     Banner: {port.banner[:100]}\n")
                else:
                    f.write("Open Ports:    No ports open\n")
                f.write("\n")

            # Footer
            f.write("=" * 80 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 80 + "\n")

    def _write_json_report(self, filepath: str, hosts: list[HostInfo], network: str,
                           ports_scanned: int, duration: float):
        """Write machine-readable JSON report"""
        report = {
            'scan_info': {
                'scan_date': datetime.now().isoformat(),
                'target': network,
                'ports_scanned': ports_scanned,
                'active_hosts': len(hosts),
                'duration_seconds': duration
            },
            'hosts': [host.to_dict() for host in hosts]
        }

        with open(filepath, 'w') as f:
            json.dump(report, f, indent=2)
