import subprocess
import time
import socket
import uuid
import urllib.request
import ssl


def capture_traffic(duration=8):

    process = None

    try:
        command = [
            "tshark",
            "-i", "any",
            "-p",
            "-f", "(host 127.0.0.1 and tcp) or port 53",
            "-a", f"duration:{duration}",
            "-T", "fields",
            "-E", "separator=/t",
            "-e", "frame.number",
            "-e", "ip.src",
            "-e", "ipv6.src",
            "-e", "ip.dst",
            "-e", "ipv6.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "_ws.col.Protocol",
            "-e", "_ws.col.Info"
        ]

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        time.sleep(1)

        # Generate HTTP traffic
        for _ in range(2):
            try:
                with urllib.request.urlopen(
                    "http://127.0.0.1:8000",
                    timeout=3
                ) as response:
                    response.read()

            except Exception:
                pass

        # Generate HTTPS traffic
        # Self-signed certificate is accepted for this local lab only
        ssl_context = ssl._create_unverified_context()

        for _ in range(2):
            try:
                with urllib.request.urlopen(
                    "https://127.0.0.1:8443",
                    context=ssl_context,
                    timeout=3
                ) as response:
                    response.read()

            except Exception:
                pass

        # Generate DNS traffic
        hostname = f"{uuid.uuid4().hex}.example.com."

        try:
            socket.getaddrinfo(hostname, None)
        except socket.gaierror:
            pass

        output, errors = process.communicate(
            timeout=duration + 10
        )

        packets = []
        http_requests = []
        http_responses = []
        dns_queries = []
        dns_responses = []

        counts = {
            "DNS": 0,
            "TCP": 0,
            "HTTP": 0,
            "HTTPS": 0
        }

        for line in output.splitlines():

            fields = line.split("\t")

            if len(fields) < 11:
                continue

            (
                number,
                ipv4_src,
                ipv6_src,
                ipv4_dst,
                ipv6_dst,
                tcp_src,
                tcp_dst,
                udp_src,
                udp_dst,
                protocol,
                info
            ) = fields[:11]

            protocol = protocol.strip().upper()
            info = info.strip()

            source = ipv4_src or ipv6_src or "Unknown"
            destination = ipv4_dst or ipv6_dst or "Unknown"

            # Count TCP packets
            if tcp_src or tcp_dst:
                counts["TCP"] += 1

            # Count actual TLS packets
            if protocol.startswith("TLS") or protocol == "SSL":
                counts["HTTPS"] += 1

            # DNS analysis
            if protocol == "DNS":

                counts["DNS"] += 1

                if "Standard query response" in info:
                    dns_responses.append(info)

                elif "Standard query" in info:
                    dns_queries.append(info)

            # HTTP analysis
            if protocol == "HTTP":

                counts["HTTP"] += 1

                if info.startswith(
                    ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")
                ):
                    http_requests.append(info)

                elif "HTTP/" in info:
                    http_responses.append(info)

            packets.append({
                "number": number,
                "source": source,
                "destination": destination,
                "protocol": protocol,
                "info": info
            })

        packet_count = len(packets)

        return {
            "success": process.returncode == 0,
            "packet_count": packet_count,
            "protocol_counts": counts,
            "http_requests": http_requests,
            "http_responses": http_responses,
            "dns_queries": dns_queries,
            "dns_responses": dns_responses,
            "packets": packets,
            "output": output,
            "error": (
                None if packet_count > 0
                else errors.strip() or "No packets captured."
            )
        }

    except subprocess.TimeoutExpired:

        if process:
            process.kill()
            process.communicate()

        return {
            "success": False,
            "error": "Traffic capture timed out."
        }

    except FileNotFoundError:

        return {
            "success": False,
            "error": "TShark is not installed."
        }
