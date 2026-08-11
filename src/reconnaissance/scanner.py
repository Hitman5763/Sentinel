import socket
from concurrent.futures import ThreadPoolExecutor
from service_detector import detect_service




def scan_port(ip, port):
  ##TCP/IPv4 socket
  s= socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
  s.settimeout(5)

  try:
    s.connect((ip, port))
    return "Open"
  
  except ConnectionRefusedError:
    return "Closed"
  
  except socket.timeout:
    return "Timeout"

  except socket.error as e:
    return f"Error: {e}"
  
  finally:
    s.close()



def scan_host(ip, start_port, end_port, workers):
    results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = []

        for port in range(start_port, end_port + 1):
            future = executor.submit(scan_port, ip, port)
            futures.append((port, future))

        for port, future in futures:
            result = future.result()

            if result == "Open":
                service = detect_service(ip, port)
                results.append((port, result, service))
            else:
                results.append((port, result, None))

    return results


  


scan_results = scan_host("127.0.0.1", 8000, 8010, 5)

for port, status, service in scan_results:

    print(f"Port {port}: {status}")

    if service is not None:
        print(f"  Service: {service.service}")
        print(f"  Version: {service.version}")

