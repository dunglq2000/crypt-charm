import pandas as pd
import pyodbc
from sqlalchemy import create_engine
import urllib

df = pd.read_excel("demo_db2.xlsx", sheet_name="TransactionLog")
db_url = ('DRIVER={ODBC Driver 17 for SQL Server};SERVER=DESKTOP-5ERQGCE;DATABASE=crypto_db;Trusted_Connection=yes')

conn_str = 'mssql+pyodbc:///?odbc_connect={}'.format(db_url)
engine = create_engine(conn_str)
conn = engine.connect()
df.to_sql(name='TransactionLog',con=conn, if_exists='append',index=False)
conn.close()

cnx = pyodbc.connect(db_url)
cursor = cnx.cursor()
cursor.execute('SELECT * FROM TransactionLog')
rows = cursor.fetchall()
for row in rows:
    print(row)

cursor.close()
cnx.close()
