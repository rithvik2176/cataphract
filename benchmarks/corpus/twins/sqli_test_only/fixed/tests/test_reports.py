import sqlite3


def seed(conn, name):
    conn.execute("INSERT INTO reports(name) VALUES (?)", (name,))


def test_seed():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE reports(name TEXT)")
    seed(conn, "q1")
