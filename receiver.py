import socket

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("0.0.0.0", 1234))

s.listen(1)

client, addr = s.accept()
public_key = client.recv(2048)

with open("ca-public-key-2.pem", "wb") as f:
    f.write(public_key)
    
client.close()