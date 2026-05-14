import http.server
import socketserver
from urllib.parse import urlparse, parse_qs

class VulnHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        
        if 'file' in query:
            filename = query['file'][0]
            if "passwd" in filename:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"root:x:0:0:root:/root:/bin/bash\\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
                return
        
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Hello! Provide a file parameter.")

with socketserver.TCPServer(("", 8080), VulnHandler) as httpd:
    httpd.serve_forever()
