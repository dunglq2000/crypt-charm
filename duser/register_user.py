from pwn import remote, context
import json

context.log_level = 'Debug'

#send log 
jsLog = {}
jsLog = {'id': 'duser-new', 'log': 'register to CA to request uid and cert.'}
strLog = json.dumps(jsLog)
s_log = remote("log_node", 1335)
s_log.sendline(strLog.encode('utf-8'))
s_log.close()

s = remote("cert-auth", 1338)

with open("user-csr.pem", "rb") as f:
    data = f.read().split(b'\n')
    for line in data:
        # print(line)
        s.sendlineafter(b"Input: ", line)

uid = s.recvline().strip().decode().split(' ')[1]
print(uid)

keys = []
while True:
    try:
        line = s.recvline().strip().decode()
    except EOFError:
        break
    keys.append(line)

GPP = keys[0]

public_key = []

i = 1

while "END CERTIFICATE" not in keys[i]:
    public_key.append(keys[i])
    i += 1

public_key.append(keys[i])

abe_private_key = keys[i+1]

with open("uid", "w") as f:
    f.write(uid)
f.close()

with open(f"global-params.json", "w") as f:
    f.write(GPP)
f.close()

with open(f"user-public-key-{uid}.pem", "w") as f:
    f.write("\n".join(public_key) + "\n")
f.close()

with open(f"user-privatekeyabe-{uid}.json", "w") as f:
    f.write(abe_private_key)
f.close()

s.close()
