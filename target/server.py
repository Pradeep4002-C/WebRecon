from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8000

# Serve files only from target/www
WEB_ROOT = Path(__file__).resolve().parent / "www"

class TargetHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB_ROOT), **kwargs)


server = HTTPServer((HOST, PORT), TargetHandler)

print(f"Target server running at http://{HOST}:{PORT}")

try:
    server.serve_forever()
except KeyboardInterrupt:
    print("\nTarget server stopped.")
    server.server_close()
