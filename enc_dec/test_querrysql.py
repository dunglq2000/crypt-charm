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
  key_b64 = base64.b64encode(key) # <byte>
  print(key)
  key_db64 = key_b64.decode() # str
  print(type(key_db64)) # <str> 
  #print(len(key_hex)) # gap doi so voi key raw ?? set database on cloud x2 !

# Insert some data into table
  cursor.execute("INSERT INTO inventory (name) VALUES ('%s');" % key_db64)
  print("Inserted",cursor.rowcount,"row(s) of data.")

#Test read data:
  cursor.execute("select * from inventory;")
  rows = cursor.fetchall()
  for row in rows:
    print(row)
    #print("Data row = (%s, %s)" %(str(row[0]), str(row[1]) ))
    str_b64_2_byte64 = row[1].encode()
    str_byte64_to_bytes = base64.b64decode(str_b64_2_byte64)
    print(f"Value: {str_byte64_to_bytes} Type: {type(str_byte64_to_bytes)} ")
  
  # Cleanup
conn.commit()
cursor.close()
conn.close()
print("Done.")