import bcrypt


def store_password(user, password):
    user.password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
