FROM ubuntu:22.04

RUN apt-get update
RUN apt-get upgrade -y
RUN apt-get install python3-pip -y

WORKDIR /home/server
COPY demo_db.xlsx demo_db.xlsx
COPY read_excel.py read_excel.py
RUN pip3 install pandas sqlalchemy openpyxl pymysql cryptography

#RUN python3 read_excel.py