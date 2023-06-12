import os

import pymssql
import pyodbc
from pwn import remote, context


context.log_level = 'Debug'
r = remote("attr-auth", 2000)

conn = pyodbc.connect("DRIVER={ODBC Driver 17 for SQL Server};server=database,1433;UID=SA;PWD=Pa55w0rd;database=crypto_db;");  

cursor = conn.cursor()

cursor.execute('select * from TransactionLog')
rows = cursor.fetchall()
for row in rows:
    print(row)

r.sendlineafter(b"uid: ", open("uid", "rb").read())

uid = open("uid").read()

with open(f"user-public-key-{uid}.pem", "rb") as f:
    data = f.read().split(b'\n')
    for line in data:
        # print(line)
        r.sendlineafter(b"Input: ", line)

#cursor3 = conn.cursor()
#cursor3.execute('select * from Branch')
#cursor3.close()
#row = cursor3.fetchone()
#print(f"row={row}")

r.close()

conn.close()