import pandas as pd
import os
from sqlalchemy import create_engine

database_url = "mysql+pymysql://root:Pa$$w0rd@database:3307/crypto_db" #?charset=utf8mb4"

file = pd.read_excel("demo_db.xlsx", sheet_name="Bank")

engine = create_engine(database_url)
conn = engine.connect()

file.to_sql(name='Bank', con=conn, if_exists='append', index=False)

conn.close()