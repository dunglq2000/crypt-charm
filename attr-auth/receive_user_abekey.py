import os


uid = input("uid: ")

js = input("user-publickeyabe: ")

if not os.path.exists(f"/home/user-{uid}"):
    os.mkdir(f"/home/user-{uid}")

with open(f"/home/user-{uid}/user-publickeyabe-{uid}.json", "w") as f:
    f.write(js)
f.close()