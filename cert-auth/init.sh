#!/bin/bash
sleep 20
python3 generate_certificate.py
python3 generate_global_key.py
python3 multisocat.py
