# Secure login system

A CLI authentication flow built to get the defensive basics right: passwords hashed with bcrypt and a per-user salt, failed attempts tracked, and a temporary lockout after repeated failures. It is the control that stops online password guessing, implemented rather than described.

## Run

```bash
pip install -r requirements.txt
python app.py
```

SQLite database `users.db` is created on first run. Register, then log in.

## Sample session

```
[!] Invalid credentials. Remaining attempts: 4
[!] Invalid credentials. Remaining attempts: 3
[!] Invalid credentials. Remaining attempts: 2
[!] Invalid credentials. Remaining attempts: 1
[!] Too many failed attempts. Account locked for 120 seconds.
```

## How it works

- `bcrypt.hashpw` with `bcrypt.gensalt()` on registration. Plaintext is never stored.
- `bcrypt.checkpw` on login, so the comparison is constant-time.
- `failed_attempts` and `locked_until` live on the user row; a successful login resets both.
- Five failures lock the account for 120 seconds.

## Limitations

- Lockout is per account, not per source IP, so an attacker can lock a real user out. Real systems need both, plus a per-IP rate limit.
- No password policy at the registration step.
- No session, no password reset, no MFA.
- A missing user and a wrong password return different messages, which tells an attacker which usernames exist.

## Next

Per-IP throttling, a minimum password policy, a TOTP second factor, and one generic error message for both failure cases.
