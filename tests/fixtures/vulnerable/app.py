import hashlib
import os
import pickle

import requests

password = "sup3rsecretvalue"
DEBUG = True


def lookup(cursor, request):
    name = request.args.get("name")
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cursor.execute(query)
    cursor.execute("SELECT * FROM logs WHERE tag = '" + name + "'")


def ping(request):
    host = request.args.get("host")
    cmd = "ping -c1 " + host
    os.system(cmd)


def misc(blob, url, user_code):
    digest = hashlib.md5(b"data").hexdigest()
    obj = pickle.loads(blob)
    requests.get(url, verify=False)
    eval(user_code)
    return digest, obj
