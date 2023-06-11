FROM ubuntu:22.04

RUN export DEBIAN_FRONTEND=noninteractive

RUN apt-get update
RUN apt-get upgrade -y
RUN apt-get install python3-pip curl -y

RUN curl https://packages.microsoft.com/keys/microsoft.asc | apt-key add -

RUN curl https://packages.microsoft.com/config/ubuntu/22.04/prod.list > /etc/apt/sources.list.d/mssql-release.list
RUN exit

RUN apt-get update
RUN ACCEPT_EULA=Y apt-get install -y msodbcsql18
# optional: for bcp and sqlcmd
RUN ACCEPT_EULA=Y apt-get install -y mssql-tools18
RUN echo 'export PATH="$PATH:/opt/mssql-tools18/bin"' >> ~/.bashrc
RUN echo 'source ~/.bashrc' >> ~/.bashrc
# optional: for unixODBC development headers
RUN apt-get install -y unixodbc-dev libssl-dev iputils-ping 
# krb5-workstation krb5-libs

WORKDIR /home/server
COPY demo_db2.xlsx demo_db2.xlsx
COPY read_excel2.py read_excel2.py
RUN pip3 install pandas sqlalchemy openpyxl pyodbc cryptography

#RUN python3 read_excel2.py