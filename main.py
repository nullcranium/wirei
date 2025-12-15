import argparse
import sys
import signal
import time
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.live import Live
from rich.text import Text

from sniffer.core import Sniffer
from sniffer.parsers import EthParser, IPv4Parser, TCPParser, UDPParser, HTTPParser, TLSParser
from analyzer.threats import ThreatDetector
from analyzer.stats import StatsEngine
from logger.writer import PCAPWriter, JSONLogger
from ui.dashboard import DashboardServer

console = Console()
pcap_writer = None
json_logger = None
stats_engine = None

def packet_handler(raw_data):
    global pcap_writer, stats_engine, json_logger
    
    if pcap_writer:
        pcap_writer.write_packet(raw_data)

    eth = EthParser(raw_data)
    if eth.proto == 8:
        ipv4 = IPv4Parser(eth.data)
        if stats_engine:
            stats_engine.update(ipv4.src, ipv4.proto, len(raw_data))
        if ipv4.proto == 6:
            tcp = TCPParser(ipv4.data)
            payload = tcp.data
            if tcp.dest_port == 80 or tcp.src_port == 80:
                http = HTTPParser(payload)
                if http.is_http():
                    console.print(f"[dim cyan][HTTP][/] {ipv4.src}:{tcp.src_port} -> {ipv4.target}:{tcp.dest_port} | {http.data[:60].strip()}...")
                    
                    detector = ThreatDetector()
                    alert = detector.check_payload(payload)
                    if alert:
                        console.print(Panel(f"[bold red]{alert}[/]", title="THREAT DETECTED", border_style="red"))
                        if json_logger:
                            json_logger.log_event({
                                "type": "ALERT",
                                "src": ipv4.src,
                                "dst": ipv4.target,
                                "payload": str(payload[:100]),
                                "alert": alert
                            })
            elif tcp.dest_port == 443:
                tls = TLSParser(payload)
                if tls.sni:
                    console.print(f"[green][HTTPS][/] {ipv4.src}:{tcp.src_port} -> {ipv4.target}:{tcp.dest_port} | SNI: [bold]{tls.sni}[/]")
                    if json_logger:
                        json_logger.log_event({
                            "type": "HTTPS",
                            "src": ipv4.src,
                            "dst": ipv4.target,
                            "sni": tls.sni
                        })

def main():
    global pcap_writer, json_logger, stats_engine
    
    parser = argparse.ArgumentParser(description="Wirei: Wire Inspector")
    parser.add_argument("-i", "--iface", type=str, default="eth0", help="Network interface to sniff on")
    parser.add_argument("-o", "--output", type=str, default="capture.pcap", help="Output PCAP file")
    parser.add_argument("--port", type=int, default=8080, help="Dashboard port")
    args = parser.parse_args()

    pcap_writer = PCAPWriter(args.output)
    json_logger = JSONLogger("session_log.json")
    stats_engine = StatsEngine()
    sniffer = Sniffer(interface=args.iface)
    
    dashboard = DashboardServer(stats_engine, port=args.port)
    dashboard.start()
    
    console.clear()
    console.print(Panel.fit(
        f"[bold blue]Wirei[/] initialized on [bold green]{args.iface}[/]\n"
        f"Dashboard: [link=http://localhost:{args.port}]http://localhost:{args.port}[/link]\n"
        f"PCAP Output: [yellow]{args.output}[/]",
        title="System Status",
        border_style="blue"
    ))

    def signal_handler(sig, frame):
        console.print("\n[bold yellow][!] Stopping capture...[/]")
        sniffer.stop()
        if pcap_writer:
            pcap_writer.close()
    
        summary = stats_engine.get_summary()
        table = Table(title="Results")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="magenta")
        table.add_row("Total Packets", str(summary['total_packets']))
        table.add_row("Total Bytes", str(summary['total_bytes']))
        console.print(table)
        
        ip_table = Table(title="Top Source IPs")
        ip_table.add_column("IP Address", style="green")
        ip_table.add_column("Count", style="yellow")

        for ip, count in summary['top_ips']:
            ip_table.add_row(ip, str(count))
        console.print(ip_table)
        sys.exit(0)
    signal.signal(signal.SIGINT, signal_handler)
    sniffer.start(packet_handler)

if __name__ == "__main__":
    main()
