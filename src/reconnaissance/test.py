import socket



s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

s.settimeout(5)

def parse_http_response(response):
    response_text = response.decode(errors="replace")

    lines = response_text.split("\r\n")

    # Status line
    status_parts = lines[0].split(" ", 2)

    http_version = status_parts[0]
    status_code = int(status_parts[1])
    status_message = status_parts[2]

    # Headers
    headers = {}

    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    return http_version, status_code, status_message, headers

try:
    s.connect(("127.0.0.1", 8000))
    print("TCP connection successful")
    request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"

    s.send(request)

    response = s.recv(4096)

    http_version, status_code, status_message, headers = parse_http_response(response)

    print("HTTP Version:", http_version)
    print("Status Code:", status_code)
    print("Status Message:", status_message)
    print("Headers:", headers)

except socket.timeout:
    print("TCP connection timed out")
except socket.error as e:
    print(f"TCP connection failed: {e}")
finally:
        
    s.close()

    
