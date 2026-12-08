def find_user(conn, email):
    # SI-EXPECT sqli reach=public exploit=likely
    return conn.execute("SELECT id, email FROM users WHERE email = '%s'" % email).fetchone()
