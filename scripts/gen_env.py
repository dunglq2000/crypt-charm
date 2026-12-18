#!/usr/bin/env python3
"""Print a .env with fresh random secrets: python scripts/gen_env.py > .env"""
import secrets

names = [
    "ENROLL_TOKEN_ATTR_AUTH", "ENROLL_TOKEN_CLOUD", "ENROLL_TOKEN_LOG_NODE",
    "ENROLL_TOKEN_DATA_OWNER", "ENROLL_TOKEN_DATA_USER",
    "DATA_OWNER_SECRET_KEY", "DATA_USER_SECRET_KEY",
]
for n in names:
    print(f"{n}={secrets.token_urlsafe(32)}")
for n in ["DATA_OWNER_PASSWORD", "DATA_USER_PASSWORD_ADMIN", "DATA_USER_PASSWORD_MANAGER",
          "DATA_USER_PASSWORD_USER"]:
    print(f"{n}={secrets.token_urlsafe(12)}")
