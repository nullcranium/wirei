import http.server
import socketserver
import threading
import json
import os

class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/stats':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            # access the stats engine from the server instance
            stats = self.server.stats_engine.get_summary()
            self.wfile.write(json.dumps(stats).encode())
        elif self.path == '/':
            self.path = '/ui/templates/index.html'
            return http.server.SimpleHTTPRequestHandler.do_GET(self)
        else:
            return http.server.SimpleHTTPRequestHandler.do_GET(self)

class DashboardServer(threading.Thread):
    def __init__(self, stats_engine, port=8080):
        super().__init__()
        self.stats_engine = stats_engine
        self.port = port
        self.daemon = True # kill when main thread exits

    def run(self):
        handler = DashboardHandler
        with socketserver.TCPServer(("", self.port), handler) as httpd:
            httpd.stats_engine = self.stats_engine
            print(f"[*] Dashboard running at http://localhost:{self.port}")
            httpd.serve_forever()
