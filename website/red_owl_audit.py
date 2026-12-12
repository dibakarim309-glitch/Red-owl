import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def audit_website(raw_url):
    if not isinstance(raw_url, str):
        raise ValueError("A valid HTTPS URL is required.")

    raw_url = raw_url.strip()

    if not raw_url or any(ord(char) <= 32 or ord(char) == 127 for char in raw_url):
        raise ValueError("URL contains whitespace or control characters.")

    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError as error:
        raise ValueError("Malformed URL or port.") from error

    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS URLs are accepted.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid or credential-containing URL.")

    if port not in (None, 443):
        raise ValueError("Only the standard HTTPS port is permitted.")

    hostname = parsed.hostname.rstrip(".")
    if not hostname or hostname.lower() == "localhost" or hostname.lower().endswith(".localhost"):
        raise ValueError("Localhost targets are not supported.")

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    try:
        if ip_literal is not None:
            if not ip_literal.is_global:
                raise ValueError("Target is not a public IP address.")
            ascii_hostname = str(ip_literal)
            addresses = socket.getaddrinfo(
                ascii_hostname, 443, type=socket.SOCK_STREAM,
                flags=socket.AI_NUMERICHOST
            )
        else:
            ascii_hostname = hostname.encode("idna").decode("ascii")
            addresses = socket.getaddrinfo(
                ascii_hostname, 443, type=socket.SOCK_STREAM
            )
    except ValueError:
        raise
    except (UnicodeError, socket.gaierror, OSError) as error:
        raise RuntimeError("Hostname could not be resolved.") from error

    # Reject the hostname if ANY returned address is not globally routable.
    candidates = []
    for family, socktype, proto, canonname, sockaddr in addresses:
        ip = ipaddress.ip_address(sockaddr[0])
        if not ip.is_global:
            raise ValueError("Target resolves to a non-public IP address.")
        candidates.append((family, socktype, proto, sockaddr))

    if not candidates:
        raise RuntimeError("No usable public IP address was found.")

    context = ssl.create_default_context()
    tls_socket = None
    response = None

    try:
        # Connect to the exact IP already checked; do not resolve the
        # hostname again during connection.
        family, socktype, proto, sockaddr = candidates[0]
        raw_socket = socket.socket(family, socktype, proto)
        raw_socket.settimeout(8)
        raw_socket.connect(sockaddr)

        tls_socket = context.wrap_socket(
            raw_socket, server_hostname=ascii_hostname
        )

        host_header = f"[{ascii_hostname}]" if ":" in ascii_hostname else ascii_hostname
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query

        request_bytes = (
            f"HEAD {target} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: RedOwl-Defensive-Audit/1.0\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")

        tls_socket.sendall(request_bytes)
        response = http.client.HTTPResponse(tls_socket)
        response.begin()

        status = response.status
        headers = response.headers

        present = {}
        missing = []

        for key, label in SECURITY_HEADERS.items():
            value = headers.get(key)
            if value:
                present[label] = value
            else:
                missing.append(label)

        return {
            "hostname": ascii_hostname,
            "http_status": status,
            "https": True,
            "tls_validation": "passed",
            "redirect_followed": False,
            "headers_present": present,
            "headers_missing": missing,
            "disclaimer": (
                "Read-only header inspection; missing headers are not "
                "proof of compromise. Redirects are not followed."
            ),
        }

    except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as error:
        raise RuntimeError("Connection or TLS validation failed.") from error

    finally:
        if response is not None:
            response.close()
        if tls_socket is not None:
            tls_socket.close()
