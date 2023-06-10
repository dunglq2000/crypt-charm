# Create from official mysql image
FROM mysql:latest

# Add a database

ENV MYSQL_DATABASE crypto_db
#ENV MYSQL_ROOT_PASSWORD Pa$$w0rd

# Initial db scripts
COPY db__.sql /docker-entrypoint-initdb.d/db__.sql