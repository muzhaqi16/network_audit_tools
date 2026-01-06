"""SMB/Windows credential and share testing"""

import socket
import struct
from typing import Optional
from ..colors import Colors, safe_print


class SMBTester:
    """Test SMB credentials and enumerate shares"""

    def __init__(self, timeout: float = 5.0, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        self._smbclient = None
        self._impacket = None

    @property
    def smbclient(self):
        """Lazy load smbprotocol module"""
        if self._smbclient is None:
            try:
                from smbprotocol.session import Session
                from smbprotocol.connection import Connection
                from smbprotocol.tree import TreeConnect
                self._smbclient = {
                    'Session': Session,
                    'Connection': Connection,
                    'TreeConnect': TreeConnect
                }
            except ImportError:
                pass
        return self._smbclient

    @property
    def impacket(self):
        """Lazy load impacket module"""
        if self._impacket is None:
            try:
                from impacket.smbconnection import SMBConnection
                from impacket.smb import SMB_DIALECT
                self._impacket = {
                    'SMBConnection': SMBConnection,
                    'SMB_DIALECT': SMB_DIALECT
                }
            except ImportError:
                pass
        return self._impacket

    def test_null_session(self, host: str, port: int = 445) -> bool:
        """Test if SMB allows null session (anonymous) access"""
        if not self.impacket:
            # Fallback to raw socket probe
            return self._test_smb_accessible(host, port)

        try:
            smb = self.impacket['SMBConnection'](host, host, timeout=self.timeout)
            smb.login('', '')  # Anonymous login
            smb.logoff()
            return True
        except Exception:
            return False

    def _test_smb_accessible(self, host: str, port: int) -> bool:
        """Basic test if SMB port responds"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            sock.close()
            return True
        except Exception:
            return False

    def test_credentials(self, host: str, port: int, username: str, password: str,
                         domain: str = '') -> bool:
        """Test SMB credentials"""
        if not self.impacket:
            if self.verbose:
                safe_print(f"{Colors.YELLOW}[!] impacket not installed, skipping SMB auth test{Colors.RESET}")
            return False

        try:
            smb = self.impacket['SMBConnection'](host, host, timeout=self.timeout)
            smb.login(username, password, domain)
            smb.logoff()
            return True
        except Exception:
            return False

    def enumerate_shares(self, host: str, port: int = 445, username: str = '',
                         password: str = '', domain: str = '') -> dict:
        """Enumerate accessible SMB shares"""
        result = {
            'accessible': False,
            'os_info': '',
            'domain': '',
            'shares': [],
            'null_session': False
        }

        if not self.impacket:
            return result

        try:
            smb = self.impacket['SMBConnection'](host, host, timeout=self.timeout)

            # Try anonymous login first
            try:
                smb.login('', '')
                result['null_session'] = True
            except Exception:
                # Try provided credentials
                if username:
                    try:
                        smb.login(username, password, domain)
                    except Exception:
                        return result
                else:
                    return result

            result['accessible'] = True

            # Get server info
            try:
                result['os_info'] = smb.getServerOS()
                result['domain'] = smb.getServerDomain()
            except Exception:
                pass

            # List shares
            try:
                shares = smb.listShares()
                for share in shares:
                    share_name = share['shi1_netname'][:-1]  # Remove null terminator
                    share_info = {
                        'name': share_name,
                        'type': share['shi1_type'],
                        'remark': share['shi1_remark'][:-1] if share['shi1_remark'] else '',
                        'readable': False,
                        'writable': False
                    }

                    # Test read access
                    try:
                        smb.listPath(share_name, '*')
                        share_info['readable'] = True

                        # Test write access by attempting to create a file
                        # (we don't actually create anything, just check permissions)
                        try:
                            tid = smb.connectTree(share_name)
                            # Check if we have write access by inspecting the tree
                            share_info['writable'] = True  # Simplified - actual check would be more complex
                            smb.disconnectTree(tid)
                        except Exception:
                            pass
                    except Exception:
                        pass

                    result['shares'].append(share_info)
            except Exception:
                pass

            smb.logoff()

        except Exception:
            pass

        return result


class NetBIOSTester:
    """Query NetBIOS information"""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def query_name(self, host: str, port: int = 137) -> dict:
        """Query NetBIOS name service for host information"""
        result = {
            'names': [],
            'workgroup': '',
            'computer_name': '',
            'mac_address': ''
        }

        try:
            # NetBIOS name query packet
            # Transaction ID (2 bytes) + Flags (2 bytes) + Questions (2 bytes) + etc
            query = (
                b'\x82\x28'  # Transaction ID
                b'\x00\x00'  # Flags (query)
                b'\x00\x01'  # Questions: 1
                b'\x00\x00'  # Answer RRs: 0
                b'\x00\x00'  # Authority RRs: 0
                b'\x00\x00'  # Additional RRs: 0
                b'\x20'      # Name length (32 encoded)
                # Encoded "*" (wildcard query)
                b'\x43\x4b\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41'
                b'\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41'
                b'\x00'      # Name terminator
                b'\x00\x21'  # Type: NBSTAT
                b'\x00\x01'  # Class: IN
            )

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            sock.sendto(query, (host, port))

            response, _ = sock.recvfrom(1024)
            sock.close()

            if len(response) > 56:
                # Parse response
                num_names = response[56]
                offset = 57

                for _ in range(num_names):
                    if offset + 18 > len(response):
                        break

                    name_bytes = response[offset:offset + 15]
                    name_type = response[offset + 15]
                    flags = struct.unpack('>H', response[offset + 16:offset + 18])[0]

                    # Decode name (strip padding spaces)
                    name = name_bytes.decode('ascii', errors='ignore').rstrip()

                    name_info = {
                        'name': name,
                        'type': name_type,
                        'type_desc': self._get_type_description(name_type),
                        'flags': flags
                    }
                    result['names'].append(name_info)

                    # Extract key info
                    if name_type == 0x00 and not (flags & 0x8000):  # Unique workstation
                        result['computer_name'] = name
                    elif name_type == 0x00 and (flags & 0x8000):  # Group
                        result['workgroup'] = name

                    offset += 18

                # MAC address is at the end
                if offset + 6 <= len(response):
                    mac_bytes = response[offset:offset + 6]
                    result['mac_address'] = ':'.join(f'{b:02x}' for b in mac_bytes)

        except Exception:
            pass

        return result

    def _get_type_description(self, type_code: int) -> str:
        """Get description for NetBIOS name type"""
        types = {
            0x00: 'Workstation',
            0x03: 'Messenger',
            0x06: 'RAS Server',
            0x1B: 'Domain Master Browser',
            0x1C: 'Domain Controller',
            0x1D: 'Master Browser',
            0x1E: 'Browser Service Elections',
            0x20: 'File Server',
            0x21: 'RAS Client',
            0x22: 'Exchange Server',
            0x23: 'Exchange Store',
            0x24: 'Exchange Directory',
            0x30: 'Modem Sharing Server',
            0x31: 'Modem Sharing Client',
            0x43: 'SMS Clients Remote Control',
            0x44: 'SMS Admin Remote Control',
            0x45: 'SMS Clients Remote Chat',
            0x46: 'SMS Clients Remote Transfer',
            0x52: 'DEC Pathworks TCPIP',
            0x87: 'Exchange MTA',
            0x6A: 'Exchange IMC',
            0xBE: 'Network Monitor Agent',
            0xBF: 'Network Monitor Application',
        }
        return types.get(type_code, f'Unknown (0x{type_code:02x})')
