import os

import pymssql
import pyodbc


conn = pyodbc.connect("DRIVER={ODBC Driver 17 for SQL Server};server=database,1433;UID=SA;PWD=Pa55w0rd;database=crypto_db;");  

cursor = conn.cursor()
query = input("select table_name from information_schema.tables")

cursor.execute(query)
rows = cursor.fetchall()
for row in rows:
    print(row)

#cursor3 = conn.cursor()
#cursor3.execute('select * from Branch')
#cursor3.close()
#row = cursor3.fetchone()
#print(f"row={row}")

conn.close()