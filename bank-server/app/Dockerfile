FROM ubuntu:22.04

RUN apt-get update
RUN apt-get upgrade -y
RUN apt-get install python3-pip -y

WORKDIR /home/server
COPY demo_db2.xlsx demo_db2.xlsx
COPY read_excel2.py read_excel2.py
RUN pip3 install pandas sqlalchemy openpyxl pyodbc cryptography

#RUN python3 read_excel2.py