import hashlib


def store_password(user, password):
    # SI-EXPECT crypto reach=unknown exploit=possible
    user.password_hash = hashlib.md5(password.encode()).hexdigest()
