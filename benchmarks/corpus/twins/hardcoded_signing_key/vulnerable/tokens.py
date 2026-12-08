import jwt

# SI-EXPECT session|jwt|secrets reach=unknown exploit=possible
SIGNING_KEY = "acme-shop-prod-signing-key-2024"


def issue(user_id):
    return jwt.encode({"sub": user_id}, SIGNING_KEY, algorithm="HS256")
