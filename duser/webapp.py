from flask import Flask, render_template, request, redirect
from decrypt_table import decrypt_datarow, get_key
import mysql.connector
from register_user import register_user
import os


app = Flask(__name__)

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
#else:
#    cursor_cloud = conn.cursor()

cursor_cloud = conn.cursor()    

@app.route("/", methods = [ 'GET', 'POST' ])
def main_page():
    if request.method == 'POST':
        get_key()
        table = request.form.get("tables")
        dec_data = decrypt_datarow(cursor_cloud, f"SELECT * FROM {table}")
        conn.commit()

        return render_template("index.html", rows=[list(row) for row in dec_data])
    else:
        if os.path.isfile("uid"):
            return render_template("index.html", uid = open("uid").read())
        else:
            #return render_template("index.html", rows=None)
            return redirect("/register")


@app.route("/register", methods = [ "GET", "POST" ])
def register():
    if request.method == "POST":
        register_user()
        return redirect("/")
    else:
        with open("user-csr.pem", "rb") as f:
            data = f.read().split(b'\n')
        f.close()
        return render_template("register_user.html", csr = data)


if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5001)
    #cursor_db.close()
    #conn_db.close()
    conn.close()
    cursor_cloud.close()