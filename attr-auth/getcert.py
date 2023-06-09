import socket


s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("cert-auth-1", 1443))

with open("server-csr.pem", "rb") as f:
    csr = f.read()
    s.sendall(csr)

public_key = s.recv(2048)
with open("server-public-key.pem", "wb") as f:
    f.write(public_key)
    
s.close()