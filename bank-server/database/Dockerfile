# Create from official mysql image
# FROM mysql:latest
FROM mcr.microsoft.com/mssql/server:2019-latest

# Add a database
#ENV MYSQL_DATABASE crypto_db
#ENV MYSQL_ROOT_PASSWORD Pa$$w0rd

USER root

COPY db__.sql db__.sql
COPY import-data.sh import-data.sh
COPY entrypoint.sh entrypoint.sh

RUN chmod +x entrypoint.sh

USER mssql
CMD /bin/bash ./entrypoint.sh

# Initial db scripts
#COPY db__.sql /docker-entrypoint-initdb.d/db__.sql
