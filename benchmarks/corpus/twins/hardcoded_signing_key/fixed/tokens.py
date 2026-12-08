import os

import jwt

SIGNING_KEY = os.environ["SIGNING_KEY"]


def issue(user_id):
    return jwt.encode({"sub": user_id}, SIGNING_KEY, algorithm="HS256")
