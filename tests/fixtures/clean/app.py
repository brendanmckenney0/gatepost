import hashlib
import os
import secrets
import subprocess

import requests
import yaml

password = os.environ["DB_PASSWORD"]
DEBUG = False


def lookup(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))


def ping(host):
    subprocess.run(["ping", "-c1", host], check=True)


def misc(text, url):
    digest = hashlib.sha256(b"data").hexdigest()
    token = secrets.token_hex(16)
    requests.get(url, verify=True)
    data = yaml.safe_load(text)
    return digest, token, data
