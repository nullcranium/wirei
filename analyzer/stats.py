from collections import defaultdict

class StatsEngine:
    def __init__(self):
        self.ip_counts = defaultdict(int)
        self.proto_counts = defaultdict(int)
        self.total_packets = 0
        self.total_bytes = 0

    def update(self, src_ip, proto, size):
        self.ip_counts[src_ip] += 1
        self.proto_counts[proto] += 1
        self.total_packets += 1
        self.total_bytes += size

    def get_summary(self):
        # top 5 IPs
        top_ips = sorted(self.ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "top_ips": top_ips,
            "protocols": dict(self.proto_counts)
        }
