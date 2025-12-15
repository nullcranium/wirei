import struct
import socket

class EthParser:
    def __init__(self, raw_data):
        dest, src, prototype = struct.unpack('! 6s 6s H', raw_data[:14])
        self.dest_mac = self.get_mac_addr(dest)
        self.src_mac = self.get_mac_addr(src)
        self.proto = socket.htons(prototype)
        self.data = raw_data[14:]

    def get_mac_addr(self, bytes_addr):
        bytes_str = map('{:02x}'.format, bytes_addr)
        return ':'.join(bytes_str).upper()

class IPv4Parser:
    def __init__(self, raw_data):
        version_header_length = raw_data[0]
        self.version = version_header_length >> 4
        self.header_length = (version_header_length & 15) * 4
        self.ttl, self.proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', raw_data[:20])
        self.src = self.ipv4(src)
        self.target = self.ipv4(target)
        self.data = raw_data[self.header_length:]

    def ipv4(self, addr):
        return '.'.join(map(str, addr))

class TCPParser:
    def __init__(self, raw_data):
        (self.src_port, self.dest_port, self.sequence, self.acknowledgment, offset_reserved_flags) = struct.unpack(
            '! H H L L H', raw_data[:14])
        offset = (offset_reserved_flags >> 12) * 4
        self.flag_urg = (offset_reserved_flags & 32) >> 5
        self.flag_ack = (offset_reserved_flags & 16) >> 4
        self.flag_psh = (offset_reserved_flags & 8) >> 3
        self.flag_rst = (offset_reserved_flags & 4) >> 2
        self.flag_syn = (offset_reserved_flags & 2) >> 1
        self.flag_fin = offset_reserved_flags & 1
        self.data = raw_data[offset:]

class UDPParser:
    def __init__(self, raw_data):
        self.src_port, self.dest_port, self.size = struct.unpack('! H H 2x H', raw_data[:8])
        self.data = raw_data[8:]

class HTTPParser:
    def __init__(self, raw_data):
        try:
            self.data = raw_data.decode('utf-8')
        except:
            self.data = raw_data
    
    def is_http(self):
        if isinstance(self.data, str):
            methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "HTTP/"]
            return any(self.data.startswith(m) for m in methods)
        return False

class TLSParser:
    def __init__(self, raw_data):
        self.raw_data = raw_data
        self.sni = None
        self.parse()

    def parse(self):
        # check for tls handshake (0x16) and version (0x0301 to 0x0303)
        if len(self.raw_data) < 5:
            return
        content_type, version, length = struct.unpack('! B H H', self.raw_data[:5])
        if content_type != 0x16:
            return
        handshake_data = self.raw_data[5:]
        if len(handshake_data) < 4:
            return   
        msg_type, length = struct.unpack('! B 1x H', handshake_data[:4])
        if msg_type != 0x01:
            return
            
        offset = 4 + 2 + 32
        
        # session id
        if len(handshake_data) < offset + 1: return
        session_id_len = handshake_data[offset]
        offset += 1 + session_id_len

        if len(handshake_data) < offset + 2: return
        cipher_suites_len = struct.unpack('! H', handshake_data[offset:offset+2])[0]
        offset += 2 + cipher_suites_len

        if len(handshake_data) < offset + 1: return
        comp_methods_len = handshake_data[offset]
        offset += 1 + comp_methods_len

        if len(handshake_data) < offset + 2: return
        extensions_len = struct.unpack('! H', handshake_data[offset:offset+2])[0]
        offset += 2
        
        extensions_end = offset + extensions_len
        while offset < extensions_end:
            if len(handshake_data) < offset + 4: break
            ext_type, ext_len = struct.unpack('! H H', handshake_data[offset:offset+4])
            offset += 4
            
            if ext_type == 0x0000: # server name
                if len(handshake_data) < offset + 2: break
                server_name_list_len = struct.unpack('! H', handshake_data[offset:offset+2])[0]
                offset += 2
                
                if len(handshake_data) < offset + 1: break
                server_name_type = handshake_data[offset]
                offset += 1
                
                if server_name_type == 0: # host name
                    if len(handshake_data) < offset + 2: break
                    server_name_len = struct.unpack('! H', handshake_data[offset:offset+2])[0]
                    offset += 2
                    self.sni = handshake_data[offset:offset+server_name_len].decode('utf-8')
                    return
            else:
                offset += ext_len

