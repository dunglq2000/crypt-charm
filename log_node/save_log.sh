#! /bin/bash

socat -u TCP:duser:1339 STDOUT > tmp_log.txt

python3 log.py tmp_log.txt

cat LogFile.txt