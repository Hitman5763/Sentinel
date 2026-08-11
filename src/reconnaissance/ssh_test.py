import socket


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.bind(("127.0.0.1", 2222))
server.listen(5)

print("SSH test server listening on port 2222")

while True:
    connection, address = server.accept()

    print(f"Connection from {address}")

    connection.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

    connection.close()