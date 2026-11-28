"""Seed the SQLite database and report files. Run once at image build."""
import hashlib
import os
import sqlite3

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(APP_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "portal.db")
REPORTS_DIR = os.path.join(DATA_DIR, "reports")


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


# (username, plaintext -> stored as unsalted MD5 [A02], role, email, sig, answer)
USERS = [
    ("admin", "P@ssw0rd", "admin", "admin@acme.internal", "ops team", "blue"),
    ("jsmith", "hunter2", "user", "jsmith@acme.internal", "there", "blue"),
    ("mchen", "letmein", "user", "mchen@acme.internal", "there", "blue"),
]

REPORTS = [
    (
        1,
        "admin",
        "Infra handover notes",
        "Reminder: the internal status service only answers on loopback "
        "(http://127.0.0.1:8080/internal). Rotate the app SECRET_KEY before "
        "go-live; it is still the dev value baked into app.py.",
    ),
    (2, "jsmith", "Weekly status", "Nothing to report this week."),
    (3, "mchen", "Expense draft", "Lunch, taxi, conference ticket."),
]


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT,
            email TEXT,
            signature TEXT,
            sec_answer TEXT
        );
        CREATE TABLE reports (
            id INTEGER PRIMARY KEY,
            owner TEXT,
            title TEXT,
            body TEXT
        );
        """
    )
    for name, pw, role, email, sig, ans in USERS:
        conn.execute(
            "INSERT INTO users (username, password, role, email, signature, "
            "sec_answer) VALUES (?, ?, ?, ?, ?, ?)",
            (name, md5(pw), role, email, sig, ans),
        )
    for rid, owner, title, body in REPORTS:
        conn.execute(
            "INSERT INTO reports (id, owner, title, body) VALUES (?, ?, ?, ?)",
            (rid, owner, title, body),
        )
    conn.commit()
    conn.close()

    with open(os.path.join(REPORTS_DIR, "readme.txt"), "w") as fh:
        fh.write("Place generated reports here.\n")


if __name__ == "__main__":
    main()
