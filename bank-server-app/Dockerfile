FROM ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update
RUN apt-get upgrade -y
RUN apt-get install python3-pip curl -y

RUN curl https://packages.microsoft.com/keys/microsoft.asc | apt-key add -

RUN curl https://packages.microsoft.com/config/ubuntu/20.04/prod.list > /etc/apt/sources.list.d/mssql-release.list
# RUN exit

RUN apt-get update
RUN ACCEPT_EULA=Y apt-get install -y msodbcsql17
# optional: for bcp and sqlcmd
RUN ACCEPT_EULA=Y apt-get install -y mssql-tools
RUN echo 'export PATH="$PATH:/opt/mssql-tools/bin"' >> ~/.bashrc
#RUN echo 'source ~/.bashrc' >> ~/.bashrc

RUN apt-get -qq update
RUN apt-get install -yqq unixodbc-dev
# optional: for unixODBC development headers
RUN apt-get -yqq clean

WORKDIR /home/server
# COPY demo_db2.xlsx demo_db2.xlsx
COPY read_excel.py read_excel.py
COPY encrypt_table.py encrypt_table.py
COPY generate_key.py generate_key.py
COPY pki_helpers.py pki_helpers.py
COPY register_user.py register_user.py

#RUN pip3 install pandas sqlalchemy openpyxl pyodbc cryptography pymssql
RUN pip3 install openpyxl pyodbc cryptography pymssql pwntools

RUN python3 generate_key.py

#RUN python3 read_excel2.py