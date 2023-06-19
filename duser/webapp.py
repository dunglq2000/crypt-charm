from flask import Flask, render_template, request
from decrypt_table import decrypt_datarow
import mysql.connector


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
        table = request.form.get("tables")
        dec_data = decrypt_datarow(cursor_cloud, f"SELECT * FROM {table}")
        conn.commit()

        return render_template("index.html", rows=[list(row) for row in dec_data])
    else:
        return render_template("index.html", rows=None)


if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5001)
    #cursor_db.close()
    #conn_db.close()
    conn.close()
    cursor_cloud.close()