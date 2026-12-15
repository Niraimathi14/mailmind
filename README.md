# MailMind - Multi-User Email Categorizer and Auto-Summarizer

MailMind connects to a user's mailbox over IMAP, then sorts, prioritizes and summarizes every email in real time.
Each person has their own account and sees only their own mail.

**Live demo:** _add your link here after deploying_

## Features

- **Accounts:** register, login, logout, change password, delete account (removes all data)
- **Live sync:** IMAP IDLE (the server pushes new mail), read-only access, automatic reconnect
- **Smart sorting:** 7 categories (Jobs, Finance, Security, Orders, Education, Social, Promotions) + priority levels
- **Auto-summary:** 2-sentence extractive summary and action items for every email
- **Deadline detection:** finds dates like "before Wednesday" or "last date 15 Dec" and shows Due / Overdue badges
- **Spam and phishing scoring:** explainable (every flag shows its reasons), with a "Not spam" override
- **Mark done, pin important**, tabbed dashboard (Inbox, Pinned, Deadlines, Done, Spam), search and filters
- **CSV export** of any view (protected against spreadsheet formula injection)
- **Sample-emails mode** to try it without connecting a mailbox

## Tech stack

Python 3, Flask, SQLite, IMAPClient, BeautifulSoup, cryptography (Fernet), HTML/CSS/JavaScript, gunicorn

## How it works

1. A user signs up (password stored only as a salted hash).
2. They connect Gmail or Yahoo with an **app password**. The login is tested first, then the password is
   **encrypted** (Fernet/AES) before it is saved.
3. A background thread per user keeps an IMAP IDLE connection open and downloads new emails.
4. Each email is cleaned, categorized (weighted keywords), scored for spam, scanned for deadlines and summarized.
5. Results are stored with the user's id; every query filters by that id, so users are isolated.
6. The dashboard refreshes every 5 seconds.

## Run it locally (Windows PowerShell)

```powershell
git clone https://github.com/YOUR-USERNAME/mailmind.git
cd mailmind
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python mailmind.py
```

Open http://127.0.0.1:5000, create an account, then connect a mailbox
(Gmail app passwords: https://myaccount.google.com/apppasswords) or click **Try with sample emails**.

## Settings (optional environment variables)

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Signs login cookies (auto-generated locally) |
| `ENCRYPTION_KEY` | Fernet key that encrypts stored mailbox passwords (auto-generated locally) |
| `INVITE_CODE` | If set, registration needs this code |
| `MAX_USERS` | Account limit (default 25) |
| `COOKIE_SECURE` | Set to `1` when served over https |
| `DATA_DIR` | Folder for the database and keys (use a persistent disk on a server) |
| `FETCH_LIMIT` | Emails read at start (default 30) |

## Security notes

- Passwords hashed (salted); mailbox app passwords encrypted at rest
- CSRF tokens on all POST requests, login lockout, secure cookie flags, security headers
- Read-only mailbox access; mail servers limited to an allowlist (no server-side request abuse)
- Output is escaped in the dashboard, so email content cannot inject scripts
- Never commit `.env`, `mailmind_keys.json` or `*.db`

## Limitations

- Categorizing, spam and deadline detection are rule-based, so they can make mistakes
- App passwords are used instead of "Sign in with Google" (OAuth)
- SQLite and one thread per user suit small groups, not thousands of users
- English-language emails only

## Future work

Google OAuth, PostgreSQL with a job queue, a trained ML classifier, daily digest, reply tracking, Docker and tests

## Author

Built by Niraimathi M, B.Tech Information Technology, Anna University BIT Campus, Tiruchirappalli.
