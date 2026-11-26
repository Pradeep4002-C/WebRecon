import ssl
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8443

# Serve files from the same directory as our HTTP server
WEB_ROOT = Path(__file__).resolve().parent / "www"


class SecureTargetHandler(SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(
            *args,
            directory=str(WEB_ROOT),
            **kwargs
        )


# Configure TLS using our OpenSSL certificate
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

cert_dir = Path(__file__).resolve().parents[1] / "certs"
local_pair = cert_dir / "local"
if local_pair.is_dir():
    cert_dir = local_pair

context.load_cert_chain(
    certfile=cert_dir / "server.crt",
    keyfile=cert_dir / "server.key"
)

server = HTTPServer((HOST, PORT), SecureTargetHandler)
server.socket = context.wrap_socket(
    server.socket,
    server_side=True
)

print(f"HTTPS server running at https://{HOST}:{PORT}")

try:
    server.serve_forever()

except KeyboardInterrupt:
    print("\nHTTPS server stopped.")

finally:
    server.server_close()
