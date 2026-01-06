"""Service enumeration testing (SNMP, DNS, RPC, NFS)"""

import socket
import struct
from typing import Optional
from ..colors import Colors, safe_print


class SNMPTester:
    """Test SNMP community strings and enumerate information"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._pysnmp = None

    @property
    def pysnmp(self):
        """Lazy load pysnmp module"""
        if self._pysnmp is None:
            try:
                from pysnmp.hlapi import (
                    getCmd, SnmpEngine, CommunityData, UdpTransportTarget,
                    ContextData, ObjectType, ObjectIdentity
                )
                self._pysnmp = {
                    'getCmd': getCmd,
                    'SnmpEngine': SnmpEngine,
                    'CommunityData': CommunityData,
                    'UdpTransportTarget': UdpTransportTarget,
                    'ContextData': ContextData,
                    'ObjectType': ObjectType,
                    'ObjectIdentity': ObjectIdentity,
                }
            except ImportError:
                pass
        return self._pysnmp

    def test_community(self, host: str, port: int, community: str) -> bool:
        """Test if an SNMP community string works"""
        if not self.pysnmp:
            return self._test_community_raw(host, port, community)

        try:
            iterator = self.pysnmp['getCmd'](
                self.pysnmp['SnmpEngine'](),
                self.pysnmp['CommunityData'](community),
                self.pysnmp['UdpTransportTarget']((host, port), timeout=self.timeout, retries=0),
                self.pysnmp['ContextData'](),
                self.pysnmp['ObjectType'](self.pysnmp['ObjectIdentity']('1.3.6.1.2.1.1.1.0'))  # sysDescr
            )
            errorIndication, errorStatus, errorIndex, varBinds = next(iterator)
            return errorIndication is None and errorStatus == 0
        except Exception:
            return False

    def _test_community_raw(self, host: str, port: int, community: str) -> bool:
        """Test SNMP community string with raw socket"""
        try:
            # Build SNMP v1 GET request for sysDescr.0 (1.3.6.1.2.1.1.1.0)
            oid = b'\x2b\x06\x01\x02\x01\x01\x01\x00'  # 1.3.6.1.2.1.1.1.0

            community_bytes = community.encode('ascii')

            # Build PDU
            pdu = (
                b'\xa0' +  # GET request
                self._encode_length(
                    len(b'\x02\x01\x00') +  # Request ID
                    len(b'\x02\x01\x00') +  # Error status
                    len(b'\x02\x01\x00') +  # Error index
                    len(b'\x30' + self._encode_length(len(b'\x30' + self._encode_length(len(b'\x06' + bytes([len(oid)]) + oid + b'\x05\x00'))))) +
                    len(b'\x30' + self._encode_length(len(b'\x06' + bytes([len(oid)]) + oid + b'\x05\x00')))
                ) +
                b'\x02\x01\x00' +  # Request ID = 0
                b'\x02\x01\x00' +  # Error status = 0
                b'\x02\x01\x00' +  # Error index = 0
                b'\x30' + self._encode_length(  # VarBindList
                    len(b'\x30' + self._encode_length(len(b'\x06' + bytes([len(oid)]) + oid + b'\x05\x00')))
                ) +
                b'\x30' + self._encode_length(len(b'\x06' + bytes([len(oid)]) + oid + b'\x05\x00')) +
                b'\x06' + bytes([len(oid)]) + oid + b'\x05\x00'  # OID + NULL
            )

            # Build message
            message = (
                b'\x30' + self._encode_length(
                    len(b'\x02\x01\x00') +  # Version
                    len(b'\x04' + bytes([len(community_bytes)]) + community_bytes) +  # Community
                    len(pdu)
                ) +
                b'\x02\x01\x00' +  # Version = 0 (SNMPv1)
                b'\x04' + bytes([len(community_bytes)]) + community_bytes +  # Community
                pdu
            )

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            sock.sendto(message, (host, port))
            response, _ = sock.recvfrom(1024)
            sock.close()

            # Check for valid response (not error)
            return len(response) > 10 and response[0] == 0x30

        except Exception:
            return False

    def _encode_length(self, length: int) -> bytes:
        """Encode ASN.1 length"""
        if length < 128:
            return bytes([length])
        elif length < 256:
            return bytes([0x81, length])
        else:
            return bytes([0x82, (length >> 8) & 0xff, length & 0xff])

    def enumerate(self, host: str, port: int, community: str) -> dict:
        """Enumerate SNMP information with a valid community string"""
        result = {
            'community': community,
            'system': {},
            'interfaces': [],
            'processes': []
        }

        if not self.pysnmp:
            return result

        # Common OIDs to query
        oids = {
            'sysDescr': '1.3.6.1.2.1.1.1.0',
            'sysObjectID': '1.3.6.1.2.1.1.2.0',
            'sysUpTime': '1.3.6.1.2.1.1.3.0',
            'sysContact': '1.3.6.1.2.1.1.4.0',
            'sysName': '1.3.6.1.2.1.1.5.0',
            'sysLocation': '1.3.6.1.2.1.1.6.0',
        }

        try:
            for name, oid in oids.items():
                try:
                    iterator = self.pysnmp['getCmd'](
                        self.pysnmp['SnmpEngine'](),
                        self.pysnmp['CommunityData'](community),
                        self.pysnmp['UdpTransportTarget']((host, port), timeout=self.timeout, retries=0),
                        self.pysnmp['ContextData'](),
                        self.pysnmp['ObjectType'](self.pysnmp['ObjectIdentity'](oid))
                    )
                    errorIndication, errorStatus, errorIndex, varBinds = next(iterator)
                    if not errorIndication and not errorStatus:
                        for varBind in varBinds:
                            result['system'][name] = str(varBind[1])
                except Exception:
                    pass

        except Exception:
            pass

        return result


class DNSTester:
    """Test DNS for zone transfers and misconfigurations"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._dns = None

    @property
    def dns(self):
        """Lazy load dnspython module"""
        if self._dns is None:
            try:
                import dns.query
                import dns.zone
                import dns.resolver
                self._dns = {
                    'query': dns.query,
                    'zone': dns.zone,
                    'resolver': dns.resolver,
                }
            except ImportError:
                pass
        return self._dns

    def test_zone_transfer(self, host: str, domain: str) -> dict:
        """Attempt DNS zone transfer (AXFR)"""
        result = {
            'vulnerable': False,
            'domain': domain,
            'records': []
        }

        if not self.dns:
            if self.verbose:
                safe_print(f"{Colors.YELLOW}[!] dnspython not installed{Colors.RESET}")
            return result

        try:
            zone = self.dns['zone'].from_xfr(
                self.dns['query'].xfr(host, domain, timeout=self.timeout)
            )
            result['vulnerable'] = True

            for name, node in zone.nodes.items():
                for rdataset in node.rdatasets:
                    for rdata in rdataset:
                        result['records'].append({
                            'name': str(name),
                            'type': self.dns['resolver'].rdatatype.to_text(rdataset.rdtype),
                            'value': str(rdata)
                        })

        except Exception:
            pass

        return result

    def enumerate_records(self, host: str, domain: str) -> dict:
        """Enumerate common DNS record types"""
        result = {
            'domain': domain,
            'records': {}
        }

        if not self.dns:
            return result

        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME']

        try:
            resolver = self.dns['resolver'].Resolver()
            resolver.nameservers = [host]
            resolver.timeout = self.timeout
            resolver.lifetime = self.timeout

            for rtype in record_types:
                try:
                    answers = resolver.resolve(domain, rtype)
                    result['records'][rtype] = [str(rdata) for rdata in answers]
                except Exception:
                    pass

        except Exception:
            pass

        return result


class RPCTester:
    """Test RPC portmapper for registered services"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def enumerate_services(self, host: str, port: int = 111) -> dict:
        """Query RPC portmapper for registered services"""
        result = {
            'accessible': False,
            'services': []
        }

        try:
            # RPC DUMP call (program 100000, version 2, procedure 4)
            # Build RPC call message
            xid = struct.pack('>I', 0x12345678)
            msg_type = struct.pack('>I', 0)  # CALL
            rpc_version = struct.pack('>I', 2)
            program = struct.pack('>I', 100000)  # portmapper
            prog_version = struct.pack('>I', 2)
            procedure = struct.pack('>I', 4)  # DUMP

            # Authentication (NULL)
            auth_null = struct.pack('>I', 0) + struct.pack('>I', 0)

            message = xid + msg_type + rpc_version + program + prog_version + procedure + auth_null + auth_null

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # Send with record marking (TCP)
            length = struct.pack('>I', len(message) | 0x80000000)
            sock.send(length + message)

            # Receive response
            response = b''
            while len(response) < 4:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk

            if len(response) >= 4:
                result['accessible'] = True
                resp_len = struct.unpack('>I', response[:4])[0] & 0x7fffffff

                while len(response) < resp_len + 4:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk

                # Parse the response for registered programs
                offset = 28  # Skip header
                while offset + 20 <= len(response):
                    # Check for more entries indicator
                    if offset + 4 > len(response):
                        break
                    more = struct.unpack('>I', response[offset:offset + 4])[0]
                    if not more:
                        break
                    offset += 4

                    if offset + 16 > len(response):
                        break

                    prog = struct.unpack('>I', response[offset:offset + 4])[0]
                    vers = struct.unpack('>I', response[offset + 4:offset + 8])[0]
                    proto = struct.unpack('>I', response[offset + 8:offset + 12])[0]
                    rpc_port = struct.unpack('>I', response[offset + 12:offset + 16])[0]

                    proto_name = 'TCP' if proto == 6 else 'UDP' if proto == 17 else str(proto)

                    result['services'].append({
                        'program': prog,
                        'program_name': self._get_program_name(prog),
                        'version': vers,
                        'protocol': proto_name,
                        'port': rpc_port
                    })

                    offset += 16

            sock.close()

        except Exception:
            pass

        return result

    def _get_program_name(self, prog: int) -> str:
        """Get RPC program name"""
        programs = {
            100000: 'portmapper',
            100001: 'rstat',
            100002: 'rusers',
            100003: 'nfs',
            100004: 'ypserv',
            100005: 'mountd',
            100007: 'ypbind',
            100008: 'walld',
            100009: 'yppasswdd',
            100011: 'rquotad',
            100012: 'spray',
            100017: 'rexd',
            100020: 'llockmgr',
            100021: 'nlockmgr',
            100024: 'status',
            100026: 'bootparam',
            100028: 'ypupdated',
            100029: 'keyserv',
            100068: 'cmsd',
            100083: 'ttdbserverd',
            150001: 'pcnfsd',
            300019: 'amd',
            391002: 'sgi_fam',
        }
        return programs.get(prog, f'unknown ({prog})')


class NFSTester:
    """Test NFS exports"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def enumerate_exports(self, host: str, port: int = 2049) -> dict:
        """Enumerate NFS exports via mountd"""
        result = {
            'accessible': False,
            'exports': []
        }

        # First, find mountd port via RPC portmapper
        rpc = RPCTester(timeout=self.timeout)
        rpc_result = rpc.enumerate_services(host, 111)

        mountd_port = None
        for service in rpc_result.get('services', []):
            if service.get('program_name') == 'mountd' and service.get('protocol') == 'TCP':
                mountd_port = service.get('port')
                break

        if not mountd_port:
            # Try default mountd ports
            for try_port in [20048, 4046]:
                if self._test_port(host, try_port):
                    mountd_port = try_port
                    break

        if not mountd_port:
            return result

        try:
            # RPC EXPORT call to mountd (program 100005, version 3, procedure 5)
            xid = struct.pack('>I', 0x87654321)
            msg_type = struct.pack('>I', 0)  # CALL
            rpc_version = struct.pack('>I', 2)
            program = struct.pack('>I', 100005)  # mountd
            prog_version = struct.pack('>I', 3)
            procedure = struct.pack('>I', 5)  # EXPORT

            # Authentication (NULL)
            auth_null = struct.pack('>I', 0) + struct.pack('>I', 0)

            message = xid + msg_type + rpc_version + program + prog_version + procedure + auth_null + auth_null

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, mountd_port))

            # Send with record marking
            length = struct.pack('>I', len(message) | 0x80000000)
            sock.send(length + message)

            # Receive response
            response = b''
            while len(response) < 4:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk

            if len(response) >= 4:
                result['accessible'] = True
                # Parse exports from response
                # This is simplified - full parsing would be more complex
                try:
                    # Look for path strings in response
                    text = response[28:].decode('ascii', errors='ignore')
                    # Extract what looks like paths
                    import re
                    paths = re.findall(r'/[a-zA-Z0-9_/.-]+', text)
                    for path in paths:
                        if len(path) > 1:
                            result['exports'].append({
                                'path': path,
                                'clients': '*'  # Would need more parsing for actual ACL
                            })
                except Exception:
                    pass

            sock.close()

        except Exception:
            pass

        return result

    def _test_port(self, host: str, port: int) -> bool:
        """Test if a port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            sock.close()
            return True
        except Exception:
            return False
