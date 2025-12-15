import struct
import time
import json
import os

class PCAPWriter:
    def __init__(self, filename="capture.pcap"):
        self.filename = filename
        self.file = open(self.filename, 'wb')
        self.write_header()

    def write_header(self):
        header = struct.pack('! I H H I I I I', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        self.file.write(header)
        self.file.flush()

    def write_packet(self, raw_data):
        ts = time.time()
        sec = int(ts)
        usec = int((ts - sec) * 1000000)
        length = len(raw_data)
        
        header = struct.pack('! I I I I', sec, usec, length, length)
        self.file.write(header)
        self.file.write(raw_data)
        self.file.flush()

    def close(self):
        self.file.close()

class JSONLogger:
    def __init__(self, filename="session_log.json"):
        self.filename = filename
        if not os.path.exists(self.filename):
            with open(self.filename, 'w') as f:
                json.dump([], f)

    def log_event(self, event_data):
        try:
            with open(self.filename, 'r+') as f:
                try:
                    data = json.load(f)
                except json.JSONDecodeError:
                    data = []
                event_data['timestamp'] = time.time()
                data.append(event_data)
                f.seek(0)
                json.dump(data, f, indent=4)
        except Exception as e:
            print(f"[!] Log Error: {e}")
