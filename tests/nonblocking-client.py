"""Independent TLS peer for the ASDF integration test (Python standard library)."""
import socket
import ssl
import sys

address = ("127.0.0.1", int(sys.argv[1]))
with socket.create_connection(address, timeout=10) as stalled:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Disposable test certificate only.
    with context.wrap_socket(socket.create_connection(address, timeout=10),
                             server_hostname="localhost") as connection:
        payload = bytes(i % 251 for i in range(40000))
        connection.sendall(payload)
        received = bytearray()
        while len(received) < len(payload):
            part = connection.recv(4096)
            assert part, "Premature EOF"
            received.extend(part)
        assert received == payload
        connection.unwrap().close()
print("Independent Python TLS peer: 40000-byte echo and orderly close passed.")
