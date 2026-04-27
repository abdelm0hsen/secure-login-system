import sqlite3
import time
from getpass import getpass

import bcrypt

DB_FILE = "users.db"
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 120


def get_connection():
    return sqlite3.connect(DB_FILE)


def initialize_database() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash BLOB NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0
            )
            """
        )
        conn.commit()


def register_user(username: str, password: str) -> bool:
    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def find_user(username: str):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT username, password_hash, failed_attempts, locked_until FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return row


def update_security_state(username: str, failed_attempts: int, locked_until: float) -> None:
    with get_connection() as conn:
        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
            (failed_attempts, locked_until, username),
        )
        conn.commit()


def reset_security_state(username: str) -> None:
    update_security_state(username, 0, 0)


def login_user(username: str, password: str) -> bool:
    user = find_user(username)
    if not user:
        print("[!] User not found.")
        return False

    _, password_hash, failed_attempts, locked_until = user
    now = time.time()

    if locked_until > now:
        remaining = int(locked_until - now)
        print(f"[!] Account is locked. Try again in {remaining} seconds.")
        return False

    if bcrypt.checkpw(password.encode("utf-8"), password_hash):
        reset_security_state(username)
        print("[+] Login successful.")
        return True

    failed_attempts += 1
    # Lock the account briefly after too many failed attempts.
    if failed_attempts >= MAX_FAILED_ATTEMPTS:
        update_security_state(username, failed_attempts, now + LOCKOUT_SECONDS)
        print("[!] Too many failed attempts. Account locked for 120 seconds.")
    else:
        update_security_state(username, failed_attempts, 0)
        print(f"[!] Invalid credentials. Remaining attempts: {MAX_FAILED_ATTEMPTS - failed_attempts}")
    return False


def prompt_credentials(action: str):
    print(f"\n--- {action} ---")
    username = input("Username: ").strip()
    password = getpass("Password: ").strip()
    return username, password


def run_cli() -> None:
    initialize_database()
    while True:
        print("\nSecure Login System")
        print("1. Register")
        print("2. Login")
        print("3. Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            username, password = prompt_credentials("Register")
            if not username or not password:
                print("[!] Username and password are required.")
                continue
            if register_user(username, password):
                print("[+] User registered successfully.")
            else:
                print("[!] Username already exists.")
        elif choice == "2":
            username, password = prompt_credentials("Login")
            login_user(username, password)
        elif choice == "3":
            print("Goodbye.")
            break
        else:
            print("[!] Invalid option.")


if __name__ == "__main__":
    run_cli()
