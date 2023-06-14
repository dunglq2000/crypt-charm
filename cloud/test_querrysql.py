import mysql.connector
from mysql.connector import errorcode
#from AES_GCM_TEST import encrypt_AES_GCM, decrypt_AES_GCM
from Crypto.Random import get_random_bytes
import base64

config = {
  'host':'democrypto.mysql.database.azure.com',
  'user':'demo',
  'password':'crypto@12345',
  'database':'testsql'
}

# Construct connection string

try:
   conn = mysql.connector.connect(**config)
   print("Connection established")
except mysql.connector.Error as err:
  if err.errno == errorcode.ER_ACCESS_DENIED_ERROR:
    print("Something is wrong with the user name or password")
  elif err.errno == errorcode.ER_BAD_DB_ERROR:
    print("Database does not exist")
  else:
    print(err)
else:
  cursor = conn.cursor()
  # Drop previous table of same name if one exists

  #cursor.execute("DROP TABLE IF EXISTS inventory;")
  print("Finished dropping table (if existed).")
  #Create table 
  cursor.execute("create table if not exists inventory(id serial PRIMARY KEY, name varchar(50));")

  cursor.execute("SELECT * FROM inventory;")
  rows = cursor.fetchall()
  print("Read",cursor.rowcount,"row(s) of data.")

  # test send data
  key = get_random_bytes(16)
  k = base64.b64encode(key)  #dùng base64 để giảm size so với hex str
  k_b64 = k.decode()

  print(type(k_b64)) # <str> 

# Insert some data into table
  cursor.execute("INSERT INTO inventory (name) VALUES ('%s');" % key_hex)
  print("Inserted",cursor.rowcount,"row(s) of data.")

#Test read data:
  cursor.execute("select * from inventory;")
  rows = cursor.fetchall()
  for row in rows:
    print("Data row = (%s, %s)" %(str(row[0]), str(row[1]) ))
    b642byte = row[1].encode()
    b2b_ = base64.b64decode(b642byte)
    print(f"Value: {b2b_} Type: {type(b2b_)} ")
  
  # Cleanup
conn.commit()
cursor.close()
conn.close()
print("Done.")