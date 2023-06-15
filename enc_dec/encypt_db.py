import os
import pymssql
import pyodbc
import base64
import mysql.connector
from mysql.connector import errorcode
from Crypto.Random import get_random_bytes
import base64
from charm.toolbox.pairinggroup import PairingGroup,ZR,G1,GT,pair
from aes_gcm_128_helpers import encrypt_AES_GCM, decrypt_AES_GCM
from cp_abe_services import encrypt_content_key


groupObj = PairingGroup('SS512')


def encrypt_datarow(cursor, str_querry):   #cái này gửi lên cloud 
    cursor.execute(str_querry)
    rows = cursor.fetchall()
    enc_data = []
    for row in rows:
        #get data in 1 row of rows
        plaintext = ""
        for index in range(len(row)):
            if(index == len(row)-1):
                plaintext += str(row[index])
            else:
                plaintext += str(row[index])+'\x00'
        
        key = groupObj.random(GT)
        key_AES = groupObj.serialize(key)[:16]
        policy_str = '((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))'
        #send key <pairing group> to Encrypt(content key)
        key = encrypt_content_key(key,policy_str)
        ret_ciphertext = encrypt_AES_GCM(plaintext,key_AES) # <byte>
        #convert ret_cipher to base64 from bytes
        b64_ret_ciphertext = base64.b64encode(ret_ciphertext) # <byte> of b64
        b64_ret_ciphertext = b64_ret_ciphertext.decode() # string
        my_tuple= (b64_ret_ciphertext,key) # (ciphertext, enc(content k) )
        enc_data.append(my_tuple)

    return enc_data


def encrypt_eachrow(data):
    plaintext = ""
    for index in range(len(data)):
        if(index == len(data)-1):
            plaintext += str(data[index])
        else:
            plaintext += str(data[index])+'\x00'
    
    key = groupObj.random(GT)
    key_AES = groupObj.serialize(key)[:16]
    policy_str = '((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))'
    #send key <pairing group> to Encrypt(content key)
    key = encrypt_content_key(key,policy_str)
    ret_ciphertext = encrypt_AES_GCM(plaintext,key_AES) # <byte>
    #convert ret_cipher to base64 from bytes
    b64_ret_ciphertext = base64.b64encode(ret_ciphertext) # <byte> of b64
    b64_ret_ciphertext = b64_ret_ciphertext.decode() # string
    
    enc_data= (b64_ret_ciphertext,key)
    return enc_data


def inputBank(table, cursor_db):
    values = []
    print ("Enter with the following format: (BANKID, BANKNAME,	BANKADDR)")
    for i in range (3):
       tmp = input()
       values.append(tmp)
    cursor_db.execute(f"insert into {table} values ({values[0]},{values[1]}, {values[2]})")
    
    enc_data = encrypt_eachrow(table)
    return enc_data


def inputBranch(table, cursor):
    values = []
    print ("Enter with the following format: (BRANCHID,	BRANCHNAME,	ADDRESS, BANKID)")
    for i in range (4):
       tmp = input()
       values.append(tmp)
    cursor_db.execute(f"insert into {table} values ({values[0]},{values[1]}, {values[2]}, {values[3]})")
    
    enc_data = encrypt_eachrow(table)
    return enc_data
  

def inputCustomer(table, cursor):
    values = []
    print ("Enter with the following format: (CUSID, CUSNAME, SEX, DATEOFBIRTH, SOCIALID, EMAIL, ADDRESS)")
    for i in range (7):
       tmp = input()
       values.append(tmp)
    cursor_db.execute(f"insert into {table} values ({values[0]},{values[1]}, {values[2]}, {values[3]}, {values[4]}, {values[5]}, {values[6]})")
    
    enc_data = encrypt_eachrow(table)
    return enc_data
    

def inputAccount(table,cursor):
    values = []
    print ("Enter with the following format: (ACCID, ACCUSERNAME, ACCPASSWORD, DATEOPEN, TOTALMONEY, DVT, CUSID, BranchID)")
    for i in range (8):
       tmp = input()
       values.append(tmp)
    cursor_db.execute(f"insert into {table} values ({values[0]},{values[1]}, {values[2]}, {values[3]}, {values[4]}, {values[5]}, {values[6]}, {values[7]})")
    
    enc_data = encrypt_eachrow(table)
    return enc_data
  
  
def inputCard(table,cursor):
    values = []
    print ("Enter with the following format: (CARDID, STARTDATE, EXPIREDDATE, TYPECARD, CUSID, ACCID, BRANCHID)")
    for i in range (7):
       tmp = input()
       values.append(tmp)
    cursor_db.execute(f"insert into {table} values ({values[0]},{values[1]}, {values[2]}, {values[3]}, {values[4]}, {values[5]}, {values[6]})")
    
    enc_data = encrypt_eachrow(table)
    return enc_data
 

def inputTransactionLog(table,cursor):
    values = []
    print ("Enter with the following format: (TRANSID, CARDID, MONEY_TRANS,	MONEY_BALANCE, CONTENT_TRANS, RECV_BANK, RECV_ACC, DATE_TRANS, TIME_TRANS, DVT)")
    for i in range (10):
       tmp = input()
       values.append(tmp)
    cursor_db.execute(f"insert into {table} values ({values[0]},{values[1]}, {values[2]}, {values[3]}, {values[4]}, {values[5]}, {values[6]}, {values[7]}, {values[8]}, {values[9]})")
    
    enc_data = encrypt_eachrow(table)
    return enc_data
    

if __name__ == '__main__':

    conn_db = pyodbc.connect("DRIVER={ODBC Driver 17 for SQL Server};server=database,1433;UID=SA;PWD=Pa55w0rd;database=crypto_db;")
    cursor_db = conn_db.cursor()
    #query_table = f'select table_name from information_schema.tables'

    #set up tren cloud để lưu cipher của các data đã có sẵn.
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
        cursor_cloud = conn.cursor()
  # Drop previous table of same name if one exists

  #cursor.execute("DROP TABLE IF EXISTS inventory;")
        print("Finished dropping table (if existed).")
        #Create table 
        cursor_cloud.execute("create table if not exists Account (cipher_data varchar(200), cipher_key varchar(200));")
        cursor_cloud.execute("create table if not exists Customer (cipher_data varchar(200), cipher_key varchar(200));")
        cursor_cloud.execute("create table if not exists Bank (cipher_data varchar(200), cipher_key varchar(200));")
        cursor_cloud.execute("create table if not exists Branch (cipher_data varchar(200), cipher_key varchar(200));")
        cursor_cloud.execute("create table if not exists TransactionLog (cipher_data varchar(200), cipher_key varchar(200));")
        cursor_cloud.execute("create table if not exists Card (cipher_data varchar(200), cipher_key varchar(200))")

        enc_data = encrypt_datarow(cursor_db,'select * from Bank')
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO Bank (cipher_data, cipher_key) VALUES ('%s, %s');" %(enc_data[i][0], enc_data[i][1]))
        enc_data = encrypt_datarow(cursor_db,'select * from Branch')
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO Branch (cipher_data, cipher_key) VALUES ('%s, %s');" %(enc_data[i][0], enc_data[i][1]))
        enc_data = encrypt_datarow(cursor_db,'select * from Customer')
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO Customer (cipher_data, cipher_key) VALUES ('%s, %s');" %(enc_data[i][0], enc_data[i][1]))
        enc_data = encrypt_datarow(cursor_db,'select * from Account')
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO Account (cipher_data, cipher_key) VALUES ('%s, %s');" %(enc_data[i][0], enc_data[i][1]))
        enc_data = encrypt_datarow(cursor_db,'select * from Card')
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO Card (cipher_data, cipher_key) VALUES ('%s, %s');" %(enc_data[i][0], enc_data[i][1]))
        enc_data = encrypt_datarow(cursor_db,'select * from TransactionLog')
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO TransactionLog (cipher_data, cipher_key) VALUES ('%s, %s');" %(enc_data[i][0], enc_data[i][1]))


        #insert and enc to send to cloud
        table = input("Enter table: ")
        values = ()
        if table == 'Bank':
            values = inputBank(table, cursor_db)
            cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

        elif  table == 'Account':
            values = inputAccount(table, cursor_db)
            cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

        elif table == 'Branch':
            values = inputBranch(table, cursor_db)
            cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

        elif  table == 'Customer':
            values = inputCustomer(table, cursor_db)
            cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

        elif table == 'Card':
            values = inputCard(table, cursor_db)
            cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

        else:
            values = inputTransactionLog(table, cursor_db)
            cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))



    #dong ket noi toi cloud    
        conn.commit()
        cursor_cloud.close()
        conn.close()
    cursor_db.close()
    conn_db.close()








    
   


#Phần này để kết nối với database lấy data raw xử lý 

