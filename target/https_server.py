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


# Create HTTPS server
server = HTTPServer(
    (HOST, PORT),
    SecureTargetHandler
)

# Configure TLS using our OpenSSL certificate
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

context.load_cert_chain(
    certfile="certs/server.crt",
    keyfile="certs/server.key"
)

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
