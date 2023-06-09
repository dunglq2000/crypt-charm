#! /bin/bash

socat -u TCP:attr-auth:1339 STDOUT > server-csr.pem

python3 signing_csr.py server-csr.pem

cat server-public-key.pem