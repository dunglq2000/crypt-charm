from pwn import remote, context


context.log_level = 'Debug'

#s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
#s.connect(("cert-auth", 1338))
s = remote("cert-auth", 1338)

with open("user-csr.pem", "rb") as f:
    data = f.read().split(b'\n')
    for line in data:
        # print(line)
        s.sendlineafter(b"Input: ", line)

uid = s.recvline().strip().decode().split(' ')[1]
print(uid)

public_key = []
while True:
    try:
        line = s.recvline().strip().decode()
    except EOFError:
        break
    public_key.append(line)

with open("uid", "w") as f:
    f.write(uid)
f.close()

with open(f"user-publick-key-{uid}.pem", "w") as f:
    f.write("\n".join(public_key) + "\n")
f.close()

# s.close()
