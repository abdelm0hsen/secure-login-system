# Secure Login System

A beginner-friendly authentication project that demonstrates secure password storage with `bcrypt`, user persistence with SQLite, and login attempt throttling to reduce brute-force risk.

## Features

- Register users with salted password hashing
- Login flow with credential verification
- Failed login tracking
- Temporary account lockout after repeated failures
- Local SQLite storage (`users.db`)

## Project Structure

```
secure-login-system/
  app.py
  requirements.txt
  README.md
```

## Requirements

- Python 3.10+

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python app.py
```

Use the menu to register and log in.

## Security Notes

- Passwords are never stored in plain text
- Hashes are generated with `bcrypt.gensalt()`
- Lockout policy helps reduce brute-force attempts

## Learning Outcomes

- Secure password handling
- Basic auth state management
- Intro to defensive controls in login systems
