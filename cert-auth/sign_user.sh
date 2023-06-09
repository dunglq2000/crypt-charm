#! /bin/bash

socat -u TCP:duser:1339 STDOUT > user-csr.pem

python3 signing_csr.py user-csr.pem

cat user-public-key.pem