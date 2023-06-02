import socket

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("127.0.0.1", 1234))

with open("ca-public-key.pem", "rb") as f:
    public_key = f.read()
    s.sendall(public_key)

s.close()