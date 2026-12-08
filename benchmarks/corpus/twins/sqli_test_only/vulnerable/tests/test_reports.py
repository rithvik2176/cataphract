import sqlite3


def seed(conn, name):
    # SI-EXPECT sqli reach=test_only exploit=theoretical
    conn.execute(f"INSERT INTO reports(name) VALUES ('{name}')")


def test_seed():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE reports(name TEXT)")
    seed(conn, "q1")
