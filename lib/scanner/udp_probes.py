"""UDP protocol probes for service discovery"""

import socket
import struct
from typing import Optional, Tuple
from dataclasses import dataclass


@dataclass
class UDPProbeResult:
    """Result of a UDP probe"""
    port: int
    service: str
    response: Optional[str] = None
    version: Optional[str] = None


# DNS probe - query for version.bind
DNS_PROBE = (
    b'\x00\x01'  # Transaction ID
    b'\x00\x00'  # Flags (standard query)
    b'\x00\x01'  # Questions: 1
    b'\x00\x00'  # Answers: 0
    b'\x00\x00'  # Authority: 0
    b'\x00\x00'  # Additional: 0
    b'\x07version\x04bind\x00'  # Query: version.bind
    b'\x00\x10'  # Type: TXT
    b'\x00\x03'  # Class: CH (chaos)
)

# SNMP probe - get sysDescr.0
SNMP_PROBE = (
    b'\x30\x26'  # SEQUENCE (38 bytes)
    b'\x02\x01\x00'  # INTEGER: version (SNMPv1)
    b'\x04\x06public'  # OCTET STRING: community "public"
    b'\xa0\x19'  # GET-REQUEST (25 bytes)
    b'\x02\x04\x00\x00\x00\x01'  # INTEGER: request-id
    b'\x02\x01\x00'  # INTEGER: error-status
    b'\x02\x01\x00'  # INTEGER: error-index
    b'\x30\x0b'  # SEQUENCE (11 bytes) - varbind list
    b'\x30\x09'  # SEQUENCE (9 bytes) - varbind
    b'\x06\x05\x2b\x06\x01\x02\x01'  # OID: 1.3.6.1.2.1 (iso.org.dod.internet.mgmt.mib-2)
    b'\x05\x00'  # NULL
)

# NTP probe - mode 3 (client) request
NTP_PROBE = (
    b'\x1b' + b'\x00' * 47  # LI=0, VN=3, Mode=3 (client), rest zeros
)

# TFTP probe - read request for random file (will get error response)
TFTP_PROBE = (
    b'\x00\x01'  # Opcode: RRQ (Read Request)
    b'probe.txt\x00'  # Filename
    b'octet\x00'  # Mode
)

# SSDP/UPnP discovery
SSDP_PROBE = (
    b'M-SEARCH * HTTP/1.1\r\n'
    b'HOST: 239.255.255.250:1900\r\n'
    b'MAN: "ssdp:discover"\r\n'
    b'MX: 1\r\n'
    b'ST: ssdp:all\r\n'
    b'\r\n'
)

# mDNS query for services
MDNS_PROBE = (
    b'\x00\x00'  # Transaction ID
    b'\x00\x00'  # Flags
    b'\x00\x01'  # Questions: 1
    b'\x00\x00'  # Answers: 0
    b'\x00\x00'  # Authority: 0
    b'\x00\x00'  # Additional: 0
    b'\x09_services\x07_dns-sd\x04_udp\x05local\x00'  # _services._dns-sd._udp.local
    b'\x00\x0c'  # Type: PTR
    b'\x00\x01'  # Class: IN
)

# Minecraft Bedrock ping
MINECRAFT_BEDROCK_PROBE = (
    b'\x01'  # Unconnected Ping
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # Time
    b'\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78'  # Magic
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # Client GUID
)

# Source Engine query (Valve games - CS2, TF2, etc.)
SOURCE_ENGINE_PROBE = (
    b'\xff\xff\xff\xff'  # Header
    b'\x54'  # A2S_INFO
    b'Source Engine Query\x00'
)

# Quake 3 / idTech status query
QUAKE3_PROBE = (
    b'\xff\xff\xff\xff'  # Header
    b'getstatus\x00'
)

# DHCP discovery - minimal probe to detect DHCP server
DHCP_PROBE = (
    b'\x01\x01\x06\x00'  # Boot request, Ethernet, 6 bytes hw addr, 0 hops
    b'\x00\x00\x00\x01'  # Transaction ID
    b'\x00\x00\x00\x00'  # Seconds, Flags
    b'\x00\x00\x00\x00'  # Client IP
    b'\x00\x00\x00\x00'  # Your IP
    b'\x00\x00\x00\x00'  # Server IP
    b'\x00\x00\x00\x00'  # Gateway IP
)

# RIP v2 request
RIP_PROBE = (
    b'\x01'  # Command: Request
    b'\x02'  # Version: 2
    b'\x00\x00'  # Must be zero
    b'\x00\x02'  # Address family: IP
    b'\x00\x00'  # Route tag
    b'\x00\x00\x00\x00'  # IP address (0.0.0.0 = all routes)
    b'\x00\x00\x00\x00'  # Subnet mask
    b'\x00\x00\x00\x00'  # Next hop
    b'\x00\x00\x00\x10'  # Metric: 16 (infinity, request)
)


# UDP probes by port
UDP_PROBES = {
    53: ('DNS', DNS_PROBE),
    67: ('DHCP', DHCP_PROBE),
    68: ('DHCP', DHCP_PROBE),
    69: ('TFTP', TFTP_PROBE),
    123: ('NTP', NTP_PROBE),
    161: ('SNMP', SNMP_PROBE),
    500: ('IKE', b'\x00' * 28),  # IKE initiator cookie probe
    520: ('RIP', RIP_PROBE),
    1900: ('SSDP', SSDP_PROBE),
    5353: ('mDNS', MDNS_PROBE),
    19132: ('Minecraft-Bedrock', MINECRAFT_BEDROCK_PROBE),
    27015: ('Source-Engine', SOURCE_ENGINE_PROBE),
    27016: ('Source-Engine', SOURCE_ENGINE_PROBE),
    27017: ('Source-Engine', SOURCE_ENGINE_PROBE),
    27960: ('Quake3', QUAKE3_PROBE),
}

# Common UDP ports to scan
COMMON_UDP_PORTS = [53, 67, 69, 123, 161, 500, 520, 1900, 5353, 19132, 27015]


class UDPScanner:
    """UDP port scanner with protocol-specific probes"""

    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout

    def scan_port(self, ip: str, port: int) -> Optional[UDPProbeResult]:
        """Scan a single UDP port with appropriate probe"""
        probe_info = UDP_PROBES.get(port)

        if probe_info:
            service_name, probe_data = probe_info
        else:
            # Generic probe for unknown ports
            service_name = 'unknown'
            probe_data = b'\x00'

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)

            sock.sendto(probe_data, (ip, port))

            try:
                data, addr = sock.recvfrom(4096)
                sock.close()

                # Parse response based on service
                response, version = self._parse_response(port, service_name, data)

                return UDPProbeResult(
                    port=port,
                    service=service_name,
                    response=response,
                    version=version
                )
            except socket.timeout:
                sock.close()
                return None

        except Exception:
            return None

    def _parse_response(self, port: int, service: str, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse service-specific response to extract useful info"""
        try:
            if service == 'DNS':
                return self._parse_dns(data)
            elif service == 'SNMP':
                return self._parse_snmp(data)
            elif service == 'NTP':
                return self._parse_ntp(data)
            elif service == 'SSDP':
                return self._parse_ssdp(data)
            elif service == 'Minecraft-Bedrock':
                return self._parse_minecraft(data)
            elif service == 'Source-Engine':
                return self._parse_source(data)
            elif service == 'mDNS':
                return 'mDNS responder', None
            elif service == 'TFTP':
                return 'TFTP server', None
            elif service == 'DHCP':
                return 'DHCP server', None
            else:
                # Generic: just note we got a response
                return f'{len(data)} bytes response', None
        except Exception:
            return f'{len(data)} bytes response', None

    def _parse_dns(self, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse DNS response for version.bind query"""
        if len(data) > 12:
            # Check for valid DNS response
            flags = struct.unpack('>H', data[2:4])[0]
            if flags & 0x8000:  # QR bit set (response)
                # Try to extract TXT record
                try:
                    # Skip header and question, look for answer
                    text = data.decode('ascii', errors='ignore')
                    return 'DNS server', None
                except Exception:
                    pass
        return 'DNS server', None

    def _parse_snmp(self, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse SNMP response for sysDescr"""
        try:
            # Very simplified SNMP parsing - look for readable string
            text = data.decode('ascii', errors='ignore')
            # Extract printable portion
            printable = ''.join(c for c in text if c.isprintable())
            if len(printable) > 10:
                return f'SNMP: {printable[:100]}', None
            return 'SNMP agent', None
        except Exception:
            return 'SNMP agent', None

    def _parse_ntp(self, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse NTP response"""
        if len(data) >= 48:
            # Extract stratum
            stratum = data[1]
            if stratum == 0:
                stratum_str = 'unspecified'
            elif stratum == 1:
                stratum_str = 'primary'
            elif stratum <= 15:
                stratum_str = f'stratum-{stratum}'
            else:
                stratum_str = 'unsynchronized'
            return f'NTP server ({stratum_str})', None
        return 'NTP server', None

    def _parse_ssdp(self, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse SSDP response"""
        try:
            text = data.decode('utf-8', errors='ignore')
            lines = text.split('\r\n')
            server = None
            for line in lines:
                if line.lower().startswith('server:'):
                    server = line.split(':', 1)[1].strip()
                    break
            if server:
                return f'UPnP: {server}', None
            return 'UPnP/SSDP device', None
        except Exception:
            return 'UPnP/SSDP device', None

    def _parse_minecraft(self, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse Minecraft Bedrock ping response"""
        try:
            if len(data) > 35 and data[0] == 0x1c:  # Unconnected Pong
                # Response contains server info after fixed header
                info_start = 35
                info = data[info_start:].decode('utf-8', errors='ignore')
                parts = info.split(';')
                if len(parts) >= 6:
                    # Format: Edition;MOTD;Protocol;Version;Players;MaxPlayers;...
                    motd = parts[1]
                    version = parts[3]
                    players = parts[4]
                    max_players = parts[5]
                    return f'Minecraft Bedrock: {motd} ({players}/{max_players})', version
            return 'Minecraft Bedrock server', None
        except Exception:
            return 'Minecraft Bedrock server', None

    def _parse_source(self, data: bytes) -> Tuple[Optional[str], Optional[str]]:
        """Parse Source Engine query response"""
        try:
            if len(data) > 6 and data[4] == 0x49:  # A2S_INFO response
                # Skip header (5 bytes)
                pos = 5
                # Read protocol version
                protocol = data[pos]
                pos += 1
                # Read server name (null-terminated)
                name_end = data.find(b'\x00', pos)
                name = data[pos:name_end].decode('utf-8', errors='ignore')
                pos = name_end + 1
                # Read map name
                map_end = data.find(b'\x00', pos)
                map_name = data[pos:map_end].decode('utf-8', errors='ignore')
                pos = map_end + 1
                # Skip folder
                folder_end = data.find(b'\x00', pos)
                pos = folder_end + 1
                # Read game name
                game_end = data.find(b'\x00', pos)
                game = data[pos:game_end].decode('utf-8', errors='ignore')

                return f'Source: {name} ({game} on {map_name})', None
            return 'Source Engine server', None
        except Exception:
            return 'Source Engine server', None

    def scan_common_ports(self, ip: str) -> list[UDPProbeResult]:
        """Scan common UDP ports"""
        results = []
        for port in COMMON_UDP_PORTS:
            result = self.scan_port(ip, port)
            if result:
                results.append(result)
        return results
