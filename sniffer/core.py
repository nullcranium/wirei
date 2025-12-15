import socket
import struct
import sys
import threading
import time

class Sniffer:
    def __init__(self, interface="eth0"):
        self.interface = interface
        self.socket = None
        self.stop_sniffing = threading.Event()

    def create_socket(self):
        try:
            # captures all protocols
            self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            self.socket.bind((self.interface, 0))
        except PermissionError:
            print(f"Error: Permission denied. Run with sudo.", file=sys.stderr)
            sys.exit(1)
        except Exception as e:
            print(f"Error creating socket: {e}", file=sys.stderr)
            sys.exit(1)

    def start(self, packet_callback):
        if not self.socket:
            self.create_socket()
        try:
            while not self.stop_sniffing.is_set():
                raw_data, addr = self.socket.recvfrom(65535)
                packet_callback(raw_data)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        self.stop_sniffing.set()
        if self.socket:
            self.socket.close()
