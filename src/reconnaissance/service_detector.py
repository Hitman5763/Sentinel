import socket
from dataclasses import dataclass, field
from typing import Any

@dataclass
class ServiceResult:
    ip: str
    port: int
    protocol: str
    service: str | None = None
    version: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

def parse_http_response(response):
    response_text = response.decode(errors="replace")

    lines = response_text.split("\r\n")

    # Make sure we received something
    if not lines:
        return None

    # Make sure the response is actually HTTP
    if not lines[0].startswith("HTTP/"):
        return None

    # Parse status line
    status_parts = lines[0].split(" ", 2)

    if len(status_parts) != 3:
        return None

    http_version = status_parts[0]

    try:
        status_code = int(status_parts[1])
    except ValueError:
        return None

    status_message = status_parts[2]

    # Parse headers
    headers = {}

    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    return {
        "protocol": "HTTP",
        "version": http_version,
        "status_code": status_code,
        "status_message": status_message,
        "headers": headers
    }

def parse_ssh_banner(banner):
    parts = banner.split("-", 2)

    if len(parts) != 3:
        return None

    protocol = parts[0]

    if protocol != "SSH":
        return None

    ssh_version = parts[1]
    software_info = parts[2]

    if not ssh_version or not software_info:
        return None

    software_parts = software_info.split("_", 1)

    software = software_parts[0]
    software_version = None

    if len(software_parts) == 2:
        software_version = software_parts[1]

    return {
        "protocol": protocol,
        "version": ssh_version,
        "software": software,
        "software_version": software_version,
        "banner": banner
    }

def detect_http(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)

    try:
        s.connect((ip, port))

        request = (
            b"GET / HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )

        s.send(request)

        response = s.recv(4096)

        result = parse_http_response(response)

        # Response was not valid HTTP
        if result is None:
            return None

        # Extract server banner
        banner = result["headers"].get("server")

        server_name = None
        server_version = None

        if banner:
            server_parts = banner.split(" ", 1)
            server_product = server_parts[0]

            product_info = server_product.split("/", 1)

            server_name = product_info[0]

            if len(product_info) == 2:
                server_version = product_info[1]

        # Create common Sentinel result
        return ServiceResult(
            ip=ip,
            port=port,
            protocol="HTTP",
            service=server_name,
            version=server_version,
            metadata={
                "http_version": result["version"],
                "status_code": result["status_code"],
                "status_message": result["status_message"],
                "headers": result["headers"]
            }
        )

    except ConnectionRefusedError:
        return None

    except socket.timeout:
        return None

    except socket.error:
        return None

    finally:
        s.close()

def detect_ssh(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)

    try:
        s.connect((ip, port))

        response = s.recv(1024)

        banner = response.decode(errors="replace").strip()

        ssh_result = parse_ssh_banner(banner)

        if ssh_result is None:
            return None

        return ServiceResult(
            ip=ip,
            port=port,
            protocol="SSH",
            service=ssh_result["software"],
            version=ssh_result["software_version"],
            metadata={
                "ssh_version": ssh_result["version"],
                "banner": ssh_result["banner"]
            }
        )

    except ConnectionRefusedError:
        return None

    except socket.timeout:
        return None

    except socket.error:
        return None

    finally:
        s.close()

def detect_service(ip, port):

    # First try detectors associated with this port
    for detector in DETECTORS:

        if port in detector["ports"]:
            result = detector["function"](ip, port)

            if result is not None:
                return result

    # If no port-specific detector succeeded,
    # try the remaining detectors
    for detector in DETECTORS:

        if port not in detector["ports"]:
            result = detector["function"](ip, port)

            if result is not None:
                return result

    return None

DETECTORS = [
    {"ports": [80, 443], "function": detect_http},
    {"ports": [22], "function": detect_ssh}
]

