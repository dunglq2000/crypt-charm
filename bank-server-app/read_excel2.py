'''
import pandas as pd
import pyodbc
from sqlalchemy import create_engine


df = pd.read_excel("demo_db2.xlsx", sheet_name="TransactionLog")

db_url = "DRIVER=ODBC Driver 17 for SQL Server;"
db_url += "SERVER=database;"
db_url += "DATABASE=crypto_db;"
db_url += "TrustServerCertificate=yes;"
db_url += "Trusted_Connection=yes;"
db_url += "Encrypt=yes;"
db_url += "UID=SA;"
db_url += "PWD=Pa55w0rd;"
db_url += "Integrated_Security=SSPI;"
 
conn_str = 'mssql+pyodbc:///?odbc_connect={}'.format(db_url)

#conn_str = "mssql+pyodbc://SA:Pa55w0rd@database"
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
'''
