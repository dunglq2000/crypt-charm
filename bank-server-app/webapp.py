from flask import Flask, render_template, request, redirect
import pyodbc
from encrypt_table import encrypt_datarow
import mysql.connector


config = {
    'host':'democrypto.mysql.database.azure.com',
    'user':'demo',
    'password':'crypto@12345',
    'database':'testsql'
}


app = Flask(__name__)
conn_db = pyodbc.connect("DRIVER={ODBC Driver 17 for SQL Server};server=database,1433;UID=SA;PWD=Pa55w0rd;database=crypto_db;");  
cursor_db = conn_db.cursor()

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
    
    cursor_cloud.execute("DROP TABLE IF EXISTS TransactionLog;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Card;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Account;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Branch;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Customer;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Bank;")

    print("Finished dropping table (if existed).")
    #Create table
    cursor_cloud.execute("create table if not exists Bank (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Customer (cipher_data varchar(400), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Branch (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Account (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Card (cipher_data varchar(200), cipher_key varchar(4096))")
    cursor_cloud.execute("create table if not exists TransactionLog (cipher_data varchar(200), cipher_key varchar(4096));")
    


@app.route("/", methods = [ 'GET', 'POST' ])
def main_page():
    if request.method == 'POST':
        table = request.form.get("tables")
        enc_data = encrypt_datarow(cursor_db, f"select * from {table}")
        for i in range (0, len(enc_data)):
            cursor_cloud.execute("INSERT INTO %s (cipher_data, cipher_key) VALUES ('%s', '%s');" % (table, enc_data[i][0], enc_data[i][1]))
        conn.commit()

        return f'Successfully encrypted table {table}!!!!'
    else:
        return render_template("index.html")


@app.route("/view/", methods = [ "GET", "POST" ])
def view():
    if request.method == "POST":
        table_ = request.form.get("tables")

        return redirect(f"/view/{table_}")

        #return render_template("view_table.html", rows=rows)
    else:
        return render_template("view_table.html", rows=None)
    

@app.route("/view/<table>")
def view_table(table):
    cursor_db.execute(f"select * from {table}")
    rows = cursor_db.fetchall()

    return render_template("view_table.html", rows=[list(row) for row in rows])
    #conn_db = pyodbc.connect("DRIVER={ODBC Driver 17 for SQL Server};server=database,1433;UID=SA;PWD=Pa55w0rd;database=crypto_db;");  

    #cursor_db = conn_db.cursor()
    #cursor_db.execute("SELECT * FROM Bank")
    #rows = cursor_db.fetchall()
    #cursor_db.close()
    #conn_db.close()

if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5000)
    cursor_db.close()
    conn_db.close()
    conn.close()
    cursor_cloud.close()