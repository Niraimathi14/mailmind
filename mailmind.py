import argparse
import csv
import hmac
import io
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections import Counter
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from email import message_from_bytes, policy
from email.utils import parseaddr, parsedate_to_datetime
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

FETCH_LIMIT = int(os.getenv("FETCH_LIMIT", "30"))
MAX_USERS = int(os.getenv("MAX_USERS", "25"))
INVITE_CODE = os.getenv("INVITE_CODE", "")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "0") == "1"
DATA_DIR = Path(os.getenv("DATA_DIR") or Path(__file__).parent)
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "mailmind_multi.db"
IS_LOCAL = __name__ == "__main__"
log = logging.getLogger("mailmind")

# Only these mail servers are allowed (stops people pointing the server at random hosts).
PROVIDERS = {
    "gmail": ("Gmail", "imap.gmail.com", "https://myaccount.google.com/apppasswords"),
    "yahoo": ("Yahoo Mail", "imap.mail.yahoo.com", "https://login.yahoo.com/account/security"),
}
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,200}\.[^@\s]{2,}$")


#  1. SECRET KEYS  (cookie signing + encryption of stored mailbox passwords)

def load_keys():
    key_file = DATA_DIR / "mailmind_keys.json"
    stored = json.loads(key_file.read_text()) if key_file.exists() else {}
    secret = os.getenv("SECRET_KEY") or stored.get("secret_key")
    fernet_key = os.getenv("ENCRYPTION_KEY") or stored.get("encryption_key")
    changed = False
    if not secret:
        secret = secrets.token_hex(32)
        stored["secret_key"], changed = secret, True
    if not fernet_key:
        fernet_key = Fernet.generate_key().decode()
        stored["encryption_key"], changed = fernet_key, True
    if changed:
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(stored, f)
    return secret, Fernet(fernet_key.encode())


SECRET_KEY, FERNET = load_keys()

# =====================================================================
#  2. DATABASE  (every email row belongs to a user_id; every query filters by it)
# =====================================================================
_db_lock = threading.Lock()


def _conn():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# Columns added in version 2 (done / pinned / spam / deadline). Older databases are upgraded automatically.
EMAIL_EXTRA_COLUMNS = [
    ("done", "INTEGER NOT NULL DEFAULT 0"), ("pinned", "INTEGER NOT NULL DEFAULT 0"),
    ("is_spam", "INTEGER NOT NULL DEFAULT 0"), ("spam_score", "INTEGER NOT NULL DEFAULT 0"),
    ("spam_reasons", "TEXT"), ("deadline", "TEXT"), ("deadline_note", "TEXT"), ("deadline_kind", "TEXT"),
]


def db_init():
    with _db_lock, closing(_conn()) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS mailboxes (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            provider TEXT NOT NULL, imap_host TEXT, mail_user TEXT, enc_pass TEXT, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            uid TEXT NOT NULL, sender TEXT, subject TEXT, received TEXT, category TEXT,
            priority INTEGER, confidence REAL, summary TEXT, actions TEXT, UNIQUE(user_id, uid));
        CREATE INDEX IF NOT EXISTS idx_emails_user ON emails(user_id, received);
        """)
        have = {r["name"] for r in c.execute("PRAGMA table_info(emails)")}
        for name, ddl in EMAIL_EXTRA_COLUMNS:          # upgrade an older database in place
            if name not in have:
                c.execute(f"ALTER TABLE emails ADD COLUMN {name} {ddl}")
        c.commit()


def _one(sql, params=()):
    with closing(_conn()) as c:
        row = c.execute(sql, params).fetchone()
        return dict(row) if row else None


def db_user_create(email, pw_hash):
    with _db_lock, closing(_conn()) as c:
        try:
            cur = c.execute("INSERT INTO users(email, password_hash, created) VALUES (?,?,?)",
                            (email, pw_hash, datetime.now(timezone.utc).isoformat()))
            c.commit()
            return cur.lastrowid
        except sqlite3.IntegrityError:
            return None


def db_user_by_email(email):
    return _one("SELECT * FROM users WHERE email = ?", (email,))


def db_user_by_id(uid):
    return _one("SELECT * FROM users WHERE id = ?", (uid,))


def db_user_count():
    with closing(_conn()) as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def db_user_set_hash(uid, pw_hash):
    with _db_lock, closing(_conn()) as c:
        c.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, uid))
        c.commit()


def db_user_delete(uid):
    with _db_lock, closing(_conn()) as c:      # emails + mailbox are removed by ON DELETE CASCADE
        c.execute("DELETE FROM users WHERE id = ?", (uid,))
        c.commit()


def db_mailbox_get(uid):
    return _one("SELECT * FROM mailboxes WHERE user_id = ?", (uid,))


def db_mailbox_save(uid, provider, host, mail_user, enc_pass):
    with _db_lock, closing(_conn()) as c:
        c.execute("DELETE FROM emails WHERE user_id = ?", (uid,))   # fresh start for a new mailbox
        c.execute("INSERT OR REPLACE INTO mailboxes VALUES (?,?,?,?,?,?)",
                  (uid, provider, host, mail_user, enc_pass, datetime.now(timezone.utc).isoformat()))
        c.commit()


def db_mailbox_delete(uid):
    with _db_lock, closing(_conn()) as c:
        c.execute("DELETE FROM emails WHERE user_id = ?", (uid,))
        c.execute("DELETE FROM mailboxes WHERE user_id = ?", (uid,))
        c.commit()


def db_mailboxes_live():
    with closing(_conn()) as c:
        return [r["user_id"] for r in c.execute("SELECT user_id FROM mailboxes WHERE provider != 'demo'")]


def db_email_uids(uid):
    with closing(_conn()) as c:
        return {r[0] for r in c.execute("SELECT uid FROM emails WHERE user_id = ?", (uid,))}


def db_email_save(user_id, r):
    with _db_lock, closing(_conn()) as c:
        cur = c.execute("""INSERT OR IGNORE INTO emails
            (user_id, uid, sender, subject, received, category, priority, confidence, summary, actions,
             is_spam, spam_score, spam_reasons, deadline, deadline_note, deadline_kind)
            VALUES (:user_id, :uid, :sender, :subject, :received, :category, :priority, :confidence, :summary, :actions,
             :is_spam, :spam_score, :spam_reasons, :deadline, :deadline_note, :deadline_kind)""",
                        {**r, "user_id": user_id})
        c.commit()
        return cur.rowcount == 1


# What each dashboard tab shows. These are fixed texts, never built from user input.
VIEWS = {
    "inbox": "done = 0 AND is_spam = 0",
    "pinned": "pinned = 1 AND is_spam = 0",
    "deadlines": "deadline IS NOT NULL AND done = 0 AND is_spam = 0",
    "done": "done = 1",
    "spam": "is_spam = 1",
    "all": "1 = 1",
}
VIEW_ORDER = {"inbox": "pinned DESC, received DESC, id DESC", "all": "pinned DESC, received DESC, id DESC",
              "deadlines": "deadline ASC, received DESC"}
FLAG_COLUMNS = {"done": "done", "pinned": "pinned", "spam": "is_spam"}   # flag name -> column


def db_email_list(user_id, category=None, q=None, view="inbox", limit=300):
    view = view if view in VIEWS else "inbox"
    sql, params = f"SELECT * FROM emails WHERE user_id = ? AND {VIEWS[view]}", [user_id]
    if category:
        sql += " AND category = ?"
        params.append(category)
    if q:
        sql += " AND (subject LIKE ? OR sender LIKE ? OR summary LIKE ?)"
        params += [f"%{q}%"] * 3
    sql += f" ORDER BY {VIEW_ORDER.get(view, 'received DESC, id DESC')} LIMIT ?"
    params.append(limit)
    with closing(_conn()) as c:
        return [{k: v for k, v in dict(r).items() if k != "user_id"} for r in c.execute(sql, params)]


def db_email_stats(user_id, view="inbox"):
    view = view if view in VIEWS else "inbox"
    with closing(_conn()) as c:
        counts = dict(c.execute("""SELECT
            COALESCE(SUM(done = 0 AND is_spam = 0), 0) AS inbox,
            COALESCE(SUM(pinned = 1 AND is_spam = 0), 0) AS pinned,
            COALESCE(SUM(deadline IS NOT NULL AND done = 0 AND is_spam = 0), 0) AS deadlines,
            COALESCE(SUM(done = 1), 0) AS done,
            COALESCE(SUM(is_spam = 1), 0) AS spam,
            COALESCE(SUM(priority = 3 AND done = 0 AND is_spam = 0), 0) AS high
            FROM emails WHERE user_id = ?""", (user_id,)).fetchone())
        cats = c.execute(f"SELECT category, COUNT(*) AS n FROM emails WHERE user_id = ? AND {VIEWS[view]} "
                         "GROUP BY category ORDER BY n DESC", (user_id,)).fetchall()
    high = counts.pop("high")
    return {"counts": counts, "high": high, "categories": [dict(x) for x in cats]}


def db_email_set_flag(user_id, email_id, flag, value):
    """Change done / pinned / spam on ONE email, only if it belongs to this user."""
    column = FLAG_COLUMNS[flag]                    # flag is checked against the whitelist by the caller
    with _db_lock, closing(_conn()) as c:
        cur = c.execute(f"UPDATE emails SET {column} = ? WHERE id = ? AND user_id = ?",
                        (1 if value else 0, email_id, user_id))
        c.commit()
        return cur.rowcount == 1


def db_emails_clear(user_id):
    with _db_lock, closing(_conn()) as c:
        c.execute("DELETE FROM emails WHERE user_id = ?", (user_id,))
        c.commit()


# =====================================================================
#  3. CATEGORIZER  (weighted keywords)
# =====================================================================
RULES = {
    "Jobs & Career": {"interview": 3, "recruiter": 3, "shortlisted": 3, "offer letter": 3, "internship": 3,
                      "hiring": 2, "job": 2, "application": 2, "resume": 2, "career": 1, "opening": 1, "vacancy": 2},
    "Finance": {"invoice": 3, "credited": 3, "debited": 3, "transaction": 2, "payment": 2, "bank": 2,
                "statement": 2, "upi": 2, "refund": 2, "bill": 2, "emi": 2, "account balance": 3},
    "Security": {"security alert": 3, "otp": 3, "one-time password": 3, "verification code": 3, "suspicious": 3,
                 "new sign-in": 3, "password": 2, "login": 2, "verify": 2, "two-factor": 2},
    "Orders": {"order": 2, "shipped": 3, "delivered": 3, "out for delivery": 3, "tracking": 3,
               "delivery": 2, "purchase": 2, "receipt": 2, "dispatched": 3},
    "Education": {"assignment": 3, "exam": 3, "semester": 3, "lecture": 2, "classroom": 2, "course": 2,
                  "university": 2, "grade": 2, "webinar": 2, "workshop": 2, "hackathon": 3, "certificate": 2,
                  "syllabus": 3},
    "Social": {"followed you": 3, "mentioned you": 3, "new connection": 3, "friend request": 3, "linkedin": 2,
               "instagram": 2, "facebook": 2, "twitter": 2, "birthday": 2, "invited you": 2, "commented": 2},
    "Promotions": {"% off": 3, "discount": 3, "coupon": 3, "limited time": 3, "sale": 2, "deal": 2, "offer": 1,
                   "unsubscribe": 3, "newsletter": 3, "subscribe": 2, "exclusive": 2, "free shipping": 3,
                   "cashback": 3},
}
SENDER_HINTS = {
    "Promotions": ["newsletter", "marketing", "offers", "deals", "promo"],
    "Orders": ["orders", "shipping", "amazon", "flipkart", "swiggy", "zomato"],
    "Social": ["linkedin", "facebookmail", "instagram", "twitter"],
    "Jobs & Career": ["naukri", "indeed", "careers", "recruit", "hr@"],
    "Finance": ["bank", "paytm", "phonepe", "billing"],
    "Education": [".edu", "ac.in", "coursera", "udemy", "nptel"],
    "Security": ["security", "accounts.google"],
}
URGENT_WORDS = ["urgent", "asap", "immediately", "action required", "final notice", "due today",
                "last date", "expires today", "deadline", "within 24 hours"]
BASE_PRIORITY = {"Security": 2, "Jobs & Career": 2, "Finance": 2, "Education": 2,
                 "Orders": 1, "Social": 1, "Promotions": 1, "General": 1}


def _count(text, keyword):
    return min(len(re.findall(r"(?<!\w)" + re.escape(keyword), text)), 3)


def categorize(sender, subject, body):
    sender_l, subject_l = (sender or "").lower(), (subject or "").lower()
    body_l = (body or "").lower()[:3000]
    scores = {}
    for cat, kws in RULES.items():
        score = 0
        for kw, w in kws.items():
            if _count(subject_l, kw):
                score += w * 3
            score += w * _count(body_l, kw)
        score += sum(4 for h in SENDER_HINTS.get(cat, []) if h in sender_l)
        scores[cat] = score
    best = max(scores, key=scores.get)
    total = sum(scores.values())
    if scores[best] < 3:
        best, confidence = "General", 0.0
    else:
        confidence = round(scores[best] / total, 2) if total else 0.0
    priority = BASE_PRIORITY[best]
    if any(w in subject_l + " " + body_l for w in URGENT_WORDS) and best != "Promotions":
        priority = 3
    return {"category": best, "priority": priority, "confidence": confidence}


# =====================================================================
#  4. SUMMARIZER  (extractive)
# =====================================================================
STOP = set("""a an the and or but if of to in on at for with from by is are was were be been being this that
these those it its as we you your i our they them he she his her will would can could should may might have has
had do does did not no so than then there here also just about into over under up down out very more most any
all each other such only own same too hi hello dear thanks thank regards best""".split())
ACTION_RE = re.compile(r"\b(?:please|kindly|you need to|you must|required to|submit|confirm|reply|respond|"
                       r"register|attend|complete|due (?:on|by|today|tomorrow)|last date|before)\b", re.I)


def clean_text(text):
    kept = []
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith(">"):
            continue
        if s == "--" or s.lower().startswith(("sent from my", "get outlook for")) or re.match(r"^on .+ wrote:$", s, re.I):
            break
        kept.append(s)
    text = re.sub(r"https?://\S+", "", "\n".join(kept))
    return re.sub(r"[ \t]+", " ", text).strip()


def split_sentences(text):
    return [p.strip() for p in re.split(r"(?<=[.!?])\s+|\n+", text) if 20 <= len(p.strip()) <= 300]


def _tokens(sentence):
    return [w for w in re.findall(r"[a-z']+", sentence.lower()) if w not in STOP and len(w) > 2]


def summarize(text, max_sentences=2):
    text = clean_text(text)
    sentences = split_sentences(text)
    if not sentences:
        return text[:200]
    if len(sentences) <= max_sentences:
        return " ".join(sentences)
    freq = Counter(w for s in sentences for w in _tokens(s))
    top = max(freq.values()) if freq else 1
    scored = []
    for i, s in enumerate(sentences):
        toks = _tokens(s)
        if not toks:
            continue
        score = sum(freq[t] / top for t in toks) / math.sqrt(len(toks))
        if i == 0:
            score *= 1.3
        if re.search(r"\d", s):
            score *= 1.1
        scored.append((score, i, s))
    if not scored:
        return sentences[0]
    best = sorted(scored, reverse=True)[:max_sentences]
    best.sort(key=lambda x: x[1])
    return " ".join(s for _, _, s in best)


def extract_actions(text, limit=3):
    return [s[:160] for s in split_sentences(clean_text(text)) if ACTION_RE.search(s)][:limit]


# =====================================================================
#  4b. DEADLINE / DATE DETECTION  (finds "due tomorrow", "last date 15 Dec", "before Wednesday" ...)
# =====================================================================
MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
          "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
WEEKDAYS = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4, "saturday": 5, "sunday": 6}
_MON = (r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|"
        r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b")
ISO_RE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")
DMY_RE = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)?\s*(?:of\s+)?" + _MON + r"\.?(?:,?\s*(20\d{2}))?")
MDY_RE = re.compile(r"\b" + _MON + r"\.?\s*(\d{1,2})(?:st|nd|rd|th)?\b(?:,?\s*(20\d{2}))?")
NUM_RE = re.compile(r"\b(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4}|\d{2})\b")
REL_RE = re.compile(r"\b(day after tomorrow|tomorrow|tonight|today)\b")
WEEKDAY_RE = re.compile(r"\b(?:(next|this|coming|upcoming)\s+)?(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b")
IN_RE = re.compile(r"\b(?:in|within)\s+(\d{1,3})\s*(hours?|days?|weeks?)\b")
TIME_RE = re.compile(r"\b(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b")
DEADLINE_CUE = re.compile(r"\b(deadline|due|last date|last day|before|until|till|expires?|expiry|no later than|submit|"
                          r"submission|register|registration|apply|pay|payment|confirm|respond|reply|renew|closes?|"
                          r"closing|complete)\b")
EVENT_CUE = re.compile(r"\b(scheduled|interview|meeting|webinar|workshop|session|class|exam|arrive|arrives|arriving|"
                       r"arrival|delivery|delivered|starts?|event|conference|held|hackathon|launch|appointment|"
                       r"flight|join us|reminder)\b")


def _make_date(year, month, day, ref):
    try:
        if year is None:
            d = date(ref.year, month, day)
            if d < ref - timedelta(days=30):      # "2 Jan" written in December means next year
                d = date(ref.year + 1, month, day)
            return d
        return date(year + 2000 if year < 100 else year, month, day)
    except ValueError:
        return None


def find_dates(low, ref):
    """All dates mentioned in one lower-case sentence, as (date, text) pairs. Relative words use the email's date."""
    found = []

    def add(d, text):
        if d:
            found.append((d, text.strip()))

    for m in ISO_RE.finditer(low):
        add(_make_date(int(m[1]), int(m[2]), int(m[3]), ref), m[0])
    for m in DMY_RE.finditer(low):
        add(_make_date(int(m[3]) if m[3] else None, MONTHS[m[2][:3]], int(m[1]), ref), m[0])
    for m in MDY_RE.finditer(low):
        add(_make_date(int(m[3]) if m[3] else None, MONTHS[m[1][:3]], int(m[2]), ref), m[0])
    for m in NUM_RE.finditer(low):
        a, b, y = int(m[1]), int(m[2]), int(m[3])
        day, mon = (b, a) if (b > 12 and a <= 12) else (a, b)       # day-first (15/12/2026) unless impossible
        add(_make_date(y, mon, day, ref), m[0])
    for m in REL_RE.finditer(low):
        add(ref + timedelta(days={"day after tomorrow": 2, "tomorrow": 1}.get(m[1], 0)), m[0])
    for m in WEEKDAY_RE.finditer(low):
        ahead = (WEEKDAYS[m[2]] - ref.weekday()) % 7
        if m[1] == "next" and ahead == 0:
            ahead = 7
        add(ref + timedelta(days=ahead), m[0])
    for m in IN_RE.finditer(low):
        n, unit = int(m[1]), m[2]
        days = n // 24 if unit.startswith("hour") else n * (7 if unit.startswith("week") else 1)
        add(ref + timedelta(days=days), m[0])
    return found


def detect_deadline(subject, body, ref):
    """Returns {"date": "YYYY-MM-DD", "note": "...", "kind": "deadline"|"event"} or None."""
    text = clean_text(body)[:6000]
    best = {"deadline": None, "event": None}
    for sentence in [subject or ""] + re.split(r"(?<=[.!?])\s+|\n+", text):
        s = sentence.strip()
        if not s or len(s) > 400:
            continue
        low = s.lower()
        is_event = bool(EVENT_CUE.search(low))
        is_deadline = bool(DEADLINE_CUE.search(low)) or (bool(re.search(r"\bby\b", low)) and not is_event)
        if not (is_deadline or is_event):
            continue                                  # a date with no deadline/event wording is just history
        kind = "deadline" if is_deadline else "event"
        clock = TIME_RE.search(low)
        for d, matched in find_dates(low, ref):
            if d < ref or d > ref + timedelta(days=400):
                continue                              # past dates and far-future junk are ignored
            note = (matched + (" " + clock.group(0).upper() if clock else "")).strip()[:60]
            cur = best[kind]
            if cur is None or d < cur[0] or (d == cur[0] and len(note) > len(cur[1])):   # same day: keep the note with a time
                best[kind] = (d, note)
    for kind in ("deadline", "event"):                # a real deadline beats an event
        if best[kind]:
            return {"date": best[kind][0].isoformat(), "note": best[kind][1], "kind": kind}
    return None


# =====================================================================
#  4c. SPAM / PHISHING DETECTION  (explainable scoring: every point has a visible reason)
# =====================================================================
SPAM_LIMIT, SUSPICIOUS_LIMIT = 6, 3
SPAM_PHRASES = {
    "you have won": 4, "you've won": 4, "you are a winner": 4, "lottery": 3, "lucky draw": 4,
    "claim your prize": 4, "claim your reward": 3, "click here to claim": 3, "congratulations you": 3,
    "100% free": 2, "risk-free": 2, "risk free": 2, "act now": 2, "no investment": 3, "earn money": 2,
    "work from home": 2, "make money fast": 3, "double your money": 4, "crypto investment": 3,
    "inheritance": 3, "beneficiary": 3, "wire transfer": 2, "dear friend": 2, "unclaimed funds": 3,
    "your account will be suspended": 3, "account has been suspended": 2, "loan approved": 3,
    "viagra": 4, "casino": 3, "weight loss": 2, "once in a lifetime": 2, "processing fee": 3,
    "urgent response": 3, "free gift": 2, "cheap meds": 4,
}
# "share your OTP" is spam-like, but "do NOT share your OTP" (normal bank wording) is not.
CRED_RE = re.compile(r"(?<!not )(?<!never )(?<!n't )(?:share|send|enter|provide|confirm) your "
                     r"(?:otp|password|pin|cvv|card number|bank details)")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+")
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at"}
BAD_TLDS = (".xyz", ".top", ".click", ".loan", ".work", ".gq", ".tk", ".ml", ".cf", ".ga", ".icu", ".buzz")
BRANDS = {
    "paypal": ["paypal.com"], "google": ["google.com", "gmail.com", "googlemail.com", "youtube.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com", "office.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"], "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonpay.in"],
    "netflix": ["netflix.com"], "facebook": ["facebook.com", "facebookmail.com", "meta.com"],
    "instagram": ["instagram.com"], "linkedin": ["linkedin.com"], "flipkart": ["flipkart.com"],
    "paytm": ["paytm.com"], "phonepe": ["phonepe.com"], "swiggy": ["swiggy.in", "swiggy.com"],
    "zomato": ["zomato.com"], "hdfc": ["hdfcbank.net", "hdfcbank.com", "hdfc.com"],
    "sbi": ["sbi.co.in", "onlinesbi.com"], "icici": ["icicibank.com"],
}
OFFICIAL = {d for ds in BRANDS.values() for d in ds} | {"naukri.com", "nptel.ac.in"}
DIGIT_FIX = str.maketrans("0135", "oles")      # paypa1 -> paypal, g00gle -> google


def _domain_is(domain, official):
    return domain == official or domain.endswith("." + official)


def detect_spam(sender, subject, body, links=None):
    """Returns {"score": int, "is_spam": bool, "reasons": [top 3 reasons]}. A heuristic, not a guarantee."""
    subject, body = subject or "", body or ""
    text, subj_l = (subject + "\n" + body[:5000]).lower(), subject.lower()
    pts, seen = [], set()

    def add(points, reason):
        if reason not in seen:
            seen.add(reason)
            pts.append((points, reason))

    for phrase, p in SPAM_PHRASES.items():
        if phrase in text:
            add(p + (1 if phrase in subj_l else 0), f'Spam-style wording: "{phrase}"')
    if CRED_RE.search(text):
        add(3, "Asks you to share a password, OTP or card/bank details")
    letters = [ch for ch in subject if ch.isalpha()]
    if len(letters) >= 10 and sum(ch.isupper() for ch in letters) / len(letters) > 0.7:
        add(1, "Subject is written in ALL CAPS")
    if subject.count("!") >= 3:
        add(1, "Many exclamation marks in the subject")

    # links: visible ones in the text plus real link targets of HTML emails
    urls = [(None, u) for u in URL_RE.findall(body[:8000])] + list(links or [])
    for anchor, href in urls[:60]:
        host = (urlparse(href).hostname or "").lower() if href else ""
        if not host:
            continue
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            add(3, "A link points to a raw IP address")
        if host in SHORTENERS:
            add(2, "Uses a link shortener that hides the real address")
        if host.endswith(BAD_TLDS):
            add(2, "A link uses a domain ending often used for scams")
        if host.startswith("xn--") or ".xn--" in host:
            add(2, "A link uses look-alike (punycode) characters")
        if "@" in href.split("//", 1)[-1].split("/", 1)[0]:
            add(3, "A link contains '@' to disguise its real address")
        shown = re.search(r"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})", (anchor or "").lower())
        if shown and not (_domain_is(host, shown[1]) or _domain_is(shown[1], host)):
            add(3, "Link text shows one address but opens another")

    # sender: pretending to be a well-known brand
    name, addr = parseaddr(sender or "")
    domain = addr.split("@")[-1].lower() if "@" in addr else ""
    labels = re.split(r"[.\-]", domain.translate(DIGIT_FIX))
    words = re.findall(r"[a-z0-9]+", name.lower().translate(DIGIT_FIX))
    for brand, officials in BRANDS.items():
        if (brand in labels or brand in words) and not any(_domain_is(domain, o) for o in officials):
            add(3, f"Sender imitates {brand.title()} but is not from its official domain ({domain or 'unknown'})")
    discount = 2 if any(_domain_is(domain, o) for o in OFFICIAL) else 0

    score = max(0, sum(p for p, _ in pts) - discount)
    reasons = [r for _, r in sorted(pts, key=lambda x: -x[0])[:3]]
    return {"score": score, "is_spam": score >= SPAM_LIMIT, "reasons": reasons}


def process_email(user_id, uid, sender, subject, received_iso, body, links=None, ref_date=None):
    res = categorize(sender, subject, body)
    spam = detect_spam(sender, subject, body, links)
    ref = ref_date or datetime.fromisoformat(received_iso).date()
    dl = None if spam["is_spam"] else detect_deadline(subject, body, ref)   # scammers invent fake urgency
    priority = 1 if spam["is_spam"] else res["priority"]
    if dl and dl["kind"] == "deadline" and (date.fromisoformat(dl["date"]) - ref).days <= 2:
        priority = 3                                    # a deadline within 2 days is always high priority
    text = body if body and body.strip() else subject
    return db_email_save(user_id, {
        "uid": uid, "sender": sender, "subject": subject, "received": received_iso,
        "category": res["category"], "priority": priority, "confidence": res["confidence"],
        "summary": summarize(text), "actions": json.dumps(extract_actions(text)),
        "is_spam": 1 if spam["is_spam"] else 0, "spam_score": spam["score"],
        "spam_reasons": json.dumps(spam["reasons"]) if spam["score"] >= SUSPICIOUS_LIMIT else "[]",
        "deadline": dl["date"] if dl else None, "deadline_note": dl["note"] if dl else None,
        "deadline_kind": dl["kind"] if dl else None})


# =====================================================================
#  5. SAMPLE EMAILS  (for the "Try with sample emails" button)
# =====================================================================
SAMPLES = [
    ("careers@naukri.com", "Interview scheduled for Java Developer Intern",
     "Dear Candidate, you have been shortlisted for the Java Developer Intern position at Zoho. Your interview is "
     "scheduled for Monday at 10 AM. Please confirm your availability by replying to this email. Kindly carry a copy "
     "of your resume and college ID. The interview will have a coding round and an HR round."),
    ("alerts@hdfcbank.net", "Transaction alert: Rs. 2,499 debited",
     "Dear customer, an amount of Rs. 2,499 was debited from your account ending 4821 via UPI on Friday. If this "
     "transaction was not made by you, please call the bank immediately. Never share your OTP with anyone. "
     "Your available balance is Rs. 18,230."),
    ("no-reply@accounts.google.com", "Security alert: new sign-in on Windows",
     "Your Google account was just signed in to from a new Windows device. If this was you, you don't need to do "
     "anything. If not, please secure your account right away and change your password."),
    ("offers@flipkart.com", "Big Billion Sale: up to 70% off, limited time!",
     "Exclusive deals just for you. Get up to 70% off on electronics and fashion. Free shipping on all orders above "
     "499. Use coupon SAVE20 for extra cashback. Hurry, the sale ends tonight. Unsubscribe anytime from our newsletter."),
    ("orders@amazon.in", "Your order has been shipped",
     "Good news! Your order #402-1129 containing a mechanical keyboard has been shipped. It is out for delivery and "
     "will arrive by Saturday. You can use the tracking link to follow your package."),
    ("office@bitcampus.ac.in", "URGENT: Semester exam fee payment last date tomorrow",
     "All students of B.Tech IT must pay the semester exam fee before tomorrow 5 PM. This is the last date and no "
     "extension will be given. Please submit the payment receipt to the department office."),
    ("notifications@linkedin.com", "Arun Kumar sent you a new connection request",
     "Arun Kumar from Chennai wants to join your LinkedIn network. You have 3 mutual connections."),
    ("friend@gmail.com", "Weekend plan?",
     "Hey, are we meeting this Sunday at the beach? Let me know what time works for you and I will book the table."),
    ("events@nptel.ac.in", "Workshop: Build REST APIs with Spring Boot - register now",
     "NPTEL is conducting a free two-day workshop on Spring Boot and REST APIs. The workshop will cover controllers, "
     "JPA, and JWT security. Please register before Wednesday to receive your participation certificate."),
    ("scholarship@education.gov.in", "Scholarship application: last date {D5}",
     "The last date to submit the scholarship application is {D5}. Please upload your income certificate and mark "
     "sheet before the deadline. Late applications will not be accepted."),
    ("winner@mega-lotto-claims.xyz", "CONGRATULATIONS!!! You have won $1,000,000",
     "Dear friend, you have won the international lottery! To claim your prize send your bank details and a small "
     "processing fee today. This is a once in a lifetime offer, act now! Click here http://bit.ly/claim-now-123"),
    ('"PayPal Support" <support@paypa1-secure.xyz>', "Your account will be suspended - verify immediately",
     "We noticed suspicious activity. Your account will be suspended within 24 hours unless you confirm your password "
     "at http://192.168.4.7/paypal/login. Failure to act will result in permanent closure."),
]


def load_samples(user_id):
    now = datetime.now(timezone.utc)
    in5 = (now + timedelta(days=5)).strftime("%d %B %Y")
    for i, (sender, subject, body) in enumerate(SAMPLES):
        process_email(user_id, f"demo:{i}", sender, subject.replace("{D5}", in5),
                      (now - timedelta(minutes=17 * i)).isoformat(), body.replace("{D5}", in5))


# =====================================================================
#  6. MAIL WATCHERS  (one background thread per connected user, using IMAP IDLE)
# =====================================================================
STATUS = {}      # user_id -> {"state", "last_sync", "error"}
WATCHERS = {}    # user_id -> (thread, stop_event)
_w_lock = threading.Lock()


def set_status(uid, state, error=None, synced=False):
    cur = STATUS.get(uid, {})
    STATUS[uid] = {"state": state, "error": error,
                   "last_sync": datetime.now().strftime("%H:%M:%S") if synced else cur.get("last_sync")}


def get_body(msg):
    """Returns (text, links). links = [(anchor text, real address)] from HTML emails, used by spam detection."""
    plain, html, links = "", "", []
    for part in (msg.walk() if msg.is_multipart() else [msg]):
        if part.get_content_maintype() == "multipart" or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        try:
            content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            content = payload.decode("utf-8", errors="replace")
        if ctype == "text/plain":
            plain += content
        else:
            html += content
    text = plain
    if html:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html, "html.parser")
        links = [(a.get_text(" ", strip=True)[:200], a["href"]) for a in soup.find_all("a", href=True)][:60]
        if not plain.strip():
            for tag in soup(["script", "style"]):
                tag.decompose()
            text = soup.get_text("\n")
    return text, links


def handle_raw(user_id, uid, raw):
    msg = message_from_bytes(raw, policy=policy.default)
    try:
        sent = parsedate_to_datetime(str(msg.get("Date")))
        received, ref = sent.astimezone(timezone.utc), sent.date()     # ref = date as the sender saw it
    except Exception:
        received = datetime.now(timezone.utc)
        ref = received.date()
    body, links = get_body(msg)
    process_email(user_id, uid, str(msg.get("From", "")), str(msg.get("Subject", "") or "(no subject)"),
                  received.isoformat(), body, links=links, ref_date=ref)


def sync(server, user_id, host):
    have = db_email_uids(user_id)
    new = [u for u in server.search(["ALL"])[-FETCH_LIMIT:] if f"{host}:{u}" not in have]
    if new:
        for uid, parts in server.fetch(new, ["RFC822"]).items():
            raw = parts.get(b"RFC822") or parts.get(b"BODY[]")
            if raw:
                handle_raw(user_id, f"{host}:{uid}", raw)
    set_status(user_id, "live", synced=True)


def watcher(user_id, stop):
    from imapclient import IMAPClient
    mb = db_mailbox_get(user_id)
    if not mb or mb["provider"] == "demo":
        return
    try:
        password = FERNET.decrypt(mb["enc_pass"].encode()).decode()
    except InvalidToken:
        set_status(user_id, "error", "Saved mailbox password could not be decrypted. Please reconnect.")
        return
    host = mb["imap_host"]
    while not stop.is_set():
        try:
            set_status(user_id, "connecting")
            with IMAPClient(host, ssl=True, timeout=30) as server:
                server.login(mb["mail_user"], password)
                server.select_folder("INBOX", readonly=True)     # read-only: never changes the mailbox
                sync(server, user_id, host)
                while not stop.is_set():
                    server.idle()
                    try:
                        end = time.time() + 600
                        while not stop.is_set() and time.time() < end:
                            if server.idle_check(timeout=5):      # server pushed a notice: new mail
                                break
                    finally:
                        server.idle_done()
                    if not stop.is_set():
                        sync(server, user_id, host)
        except Exception as exc:
            msg = str(exc)
            if "AUTHENTICATIONFAILED" in msg.upper() or "invalid credentials" in msg.lower():
                set_status(user_id, "error", "Mailbox login failed. Reconnect with a new app password.")
                return
            log.warning("watcher for user %s: %s", user_id, msg)
            set_status(user_id, "error", msg[:200])
            stop.wait(30)                                         # then reconnect automatically


def start_watcher(user_id):
    stop_watcher(user_id)
    stop = threading.Event()
    t = threading.Thread(target=watcher, args=(user_id, stop), daemon=True)
    with _w_lock:
        WATCHERS[user_id] = (t, stop)
    t.start()


def stop_watcher(user_id):
    with _w_lock:
        entry = WATCHERS.pop(user_id, None)
    STATUS.pop(user_id, None)
    if entry:
        entry[1].set()


def test_login(host, mail_user, password):
    """Try to log in before saving anything. Returns None if OK, else a friendly error message."""
    from imapclient import IMAPClient
    try:
        with IMAPClient(host, ssl=True, timeout=15) as server:
            server.login(mail_user, password)
        return None
    except Exception as exc:
        text = str(exc).upper()
        if "AUTHENTICATIONFAILED" in text or "INVALID CREDENTIALS" in text or "LOGIN" in text:
            return "The mailbox rejected that login. Check the address and use an APP PASSWORD, not your normal password."
        return "Could not reach the mail server. Check your internet and try again."


# =====================================================================
#  7. WEB APP  (accounts, sessions, CSRF, rate limiting)
# =====================================================================
app = Flask(__name__, static_folder=None)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.secret_key = SECRET_KEY
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=COOKIE_SECURE,
                  PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7, MAX_CONTENT_LENGTH=64 * 1024)
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


class Limiter:
    def __init__(self, max_hits, window):
        self.max, self.window, self.hits, self.lock = max_hits, window, {}, threading.Lock()

    def _prune(self, key):
        now = time.time()
        self.hits[key] = [t for t in self.hits.get(key, []) if now - t < self.window]
        return self.hits[key]

    def blocked(self, key):
        with self.lock:
            return len(self._prune(key)) >= self.max

    def hit(self, key):
        with self.lock:
            self._prune(key).append(time.time())


LOGIN_LIMIT = Limiter(5, 300)       # 5 wrong logins per 5 minutes (per IP and per email)
REGISTER_LIMIT = Limiter(10, 3600)  # 10 registration attempts per hour per IP


def safe_eq(a, b):
    return hmac.compare_digest(a.encode(), b.encode())


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
        if not sent or not safe_eq(sent, session.get("csrf", "")):
            abort(400)


def current_user():
    if "user" not in g:
        uid = session.get("uid")
        g.user = db_user_by_id(uid) if uid else None
        if uid and g.user is None:
            session.clear()
    return g.user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            if request.path.startswith("/api/"):
                return jsonify(error="unauthorized"), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"
    if COOKIE_SECURE:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


BASE_CSS = """
:root { --bg:#f6f7fb; --card:#fff; --text:#1c2333; --muted:#6b7385; --line:#e3e6ef; --accent:#4f46e5; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1220; --card:#181c2e; --text:#e8eaf3; --muted:#9aa2b8; --line:#2a3050; --accent:#8b86ff; } }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text);
       font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; padding:16px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:26px; width:min(420px,100%); margin:10px 0; }
.card.wide { width:min(560px,100%); }
h1 { margin:0 0 4px; font-size:24px; } h2 { font-size:17px; margin:22px 0 8px; } p, li { color:var(--muted); font-size:14px; line-height:1.5; }
label { display:block; font-size:13px; margin:12px 0 4px; }
input, select { width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--line); background:var(--bg); color:var(--text); font-size:15px; }
button, .btn { display:block; width:100%; margin-top:16px; padding:11px; border:0; border-radius:8px; background:var(--accent);
       color:#fff; font-size:15px; cursor:pointer; text-align:center; text-decoration:none; }
button.ghost { background:transparent; color:var(--accent); border:1px solid var(--accent); }
button.danger { background:#dc2626; }
.note { background:rgba(220,38,38,.1); border:1px solid #dc2626; color:#dc2626; border-radius:8px; padding:9px 12px; font-size:13px; margin-bottom:12px; }
.ok { background:rgba(22,163,74,.1); border:1px solid #16a34a; color:#16a34a; }
a { color:var(--accent); } .small { font-size:12px; color:var(--muted); margin-top:14px; }
"""
HEAD = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>MailMind</title>
<style>{{ css|safe }}</style></head><body><main class="card {{ cls|default('') }}">
{% for cat, m in get_flashed_messages(with_categories=true) %}<div class="note {{ 'ok' if cat == 'ok' else '' }}">{{ m }}</div>{% endfor %}"""
FOOT = "</main></body></html>"


def page(body, cls="", **ctx):
    return render_template_string(HEAD + body + FOOT, css=BASE_CSS, cls=cls, csrf_token=csrf_token, **ctx)


AUTH_BODY = """
<h1>MailMind</h1><p>{{ subtitle }}</p>
<form method="post" autocomplete="on">
  <input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <label for="e">Email (your MailMind account)</label>
  <input id="e" name="email" type="email" autocomplete="username" required autofocus>
  <label for="p">Password</label>
  <input id="p" name="password" type="password" autocomplete="{{ 'new-password' if register else 'current-password' }}" required minlength="{{ 10 if register else 1 }}">
  {% if register %}
  <label for="p2">Repeat password (at least 10 characters)</label>
  <input id="p2" name="password2" type="password" autocomplete="new-password" required>
  {% if invite_required %}<label for="i">Invite code</label><input id="i" name="invite" required>{% endif %}
  {% endif %}
  <button type="submit">{{ button }}</button>
</form>
{% if register %}
<p class="small">MailMind stores the sender, subject and a short summary of your emails, and your mailbox app password in
encrypted form. You can delete everything at any time in Settings.</p>
<p class="small">Already have an account? <a href="{{ url_for('login') }}">Sign in</a></p>
{% else %}<p class="small">New here? <a href="{{ url_for('register') }}">Create an account</a></p>{% endif %}"""


@app.get("/healthz")
def healthz():
    return "ok"


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if REGISTER_LIMIT.blocked(ip):
            flash("Too many attempts. Please try again later.")
        else:
            REGISTER_LIMIT.hit(ip)
            email = request.form.get("email", "").strip().lower()
            pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
            err = None
            if INVITE_CODE and not safe_eq(request.form.get("invite", ""), INVITE_CODE):
                err = "Invalid invite code."
            elif not EMAIL_RE.match(email):
                err = "Enter a valid email address."
            elif len(pw) < 10 or len(pw) > 200:
                err = "Password must be 10 to 200 characters."
            elif pw != pw2:
                err = "The two passwords do not match."
            elif db_user_count() >= MAX_USERS:
                err = "Registration is full right now."
            else:
                user_id = db_user_create(email, generate_password_hash(pw))
                if user_id is None:
                    err = "Could not create the account. If you already registered, sign in instead."
                else:
                    session.clear()
                    session["uid"] = user_id
                    session.permanent = True
                    return redirect(url_for("connect"))
            flash(err)
    return page(AUTH_BODY, subtitle="Create your account", register=True, button="Create account",
                invite_required=bool(INVITE_CODE))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")[:200]
        keys = [f"ip:{ip}", f"em:{email}"]
        if any(LOGIN_LIMIT.blocked(k) for k in keys):
            flash("Too many attempts. Try again in 5 minutes.")
        else:
            user = db_user_by_email(email)
            ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, pw)   # same work either way
            if user and ok:
                session.clear()
                session["uid"] = user["id"]
                session.permanent = True
                return redirect(url_for("index"))
            for k in keys:
                LOGIN_LIMIT.hit(k)
            flash("Wrong email or password.")
    return page(AUTH_BODY, subtitle="Sign in to see your inbox summary.", register=False, button="Sign in")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


CONNECT_BODY = """
<h1>Connect your mailbox</h1>
<p>MailMind reads your inbox (read-only) and sorts and summarizes it. Use an <b>app password</b>, never your normal password.</p>
<form method="post" action="{{ url_for('connect') }}">
  <input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <label for="pv">Mail provider</label>
  <select id="pv" name="provider">{% for k, v in providers.items() %}<option value="{{ k }}">{{ v[0] }}</option>{% endfor %}</select>
  <label for="m">Your mailbox email address</label><input id="m" name="mail_user" type="email" required>
  <label for="a">App password (16 letters for Gmail)</label>
  <input id="a" name="app_password" type="password" autocomplete="off" required>
  <button type="submit">Connect and start reading</button>
</form>
<p class="small">Gmail: turn on 2-Step Verification, then create an app password at
<a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener noreferrer">myaccount.google.com/apppasswords</a>.</p>
<form method="post" action="{{ url_for('demo') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <button class="ghost" type="submit">Or try with sample emails first</button></form>
{% if has_mailbox %}<p class="small"><a href="{{ url_for('index') }}">Back to dashboard</a></p>{% endif %}"""


@app.route("/connect", methods=["GET", "POST"])
@login_required
def connect():
    user = current_user()
    if request.method == "POST":
        provider = request.form.get("provider", "")
        mail_user = request.form.get("mail_user", "").strip().lower()
        password = request.form.get("app_password", "").replace(" ", "")
        if provider not in PROVIDERS:
            flash("Choose a mail provider from the list.")
        elif not EMAIL_RE.match(mail_user) or not password or len(password) > 100:
            flash("Enter your mailbox address and app password.")
        else:
            host = PROVIDERS[provider][1]
            problem = test_login(host, mail_user, password)
            if problem:
                flash(problem)
            else:
                db_mailbox_save(user["id"], provider, host, mail_user, FERNET.encrypt(password.encode()).decode())
                start_watcher(user["id"])
                flash("Connected! Your latest emails will appear in a few seconds.", "ok")
                return redirect(url_for("index"))
    return page(CONNECT_BODY, providers=PROVIDERS, has_mailbox=bool(db_mailbox_get(user["id"])))


@app.post("/demo")
@login_required
def demo():
    user = current_user()
    stop_watcher(user["id"])
    db_mailbox_save(user["id"], "demo", None, None, None)
    load_samples(user["id"])
    return redirect(url_for("index"))


SETTINGS_BODY = """
<h1>Settings</h1><p>Signed in as <b>{{ user_email }}</b></p>
<h2>Mailbox</h2>
{% if mailbox %}<p>{{ 'Sample emails (demo)' if mailbox.provider == 'demo' else 'Connected: ' ~ mailbox.mail_user }}</p>
<form method="post" action="{{ url_for('disconnect') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <button class="ghost" type="submit">Disconnect and delete my synced emails</button></form>
<form method="post" action="{{ url_for('rescan') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <button class="ghost" type="submit">Re-scan mailbox (re-analyzes everything, clears Done/Pinned marks)</button></form>
{% else %}<p>No mailbox connected.</p>{% endif %}
<a class="btn ghost" style="background:transparent;color:var(--accent);border:1px solid var(--accent)" href="{{ url_for('connect') }}">Connect a different mailbox</a>
<h2>Change password</h2>
<form method="post" action="{{ url_for('change_password') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <label>Current password</label><input name="current" type="password" required autocomplete="current-password">
  <label>New password (10+ characters)</label><input name="new" type="password" required minlength="10" autocomplete="new-password">
  <button type="submit">Change password</button></form>
<h2>Delete my account</h2>
<p>This permanently removes your account, your stored mailbox password and all synced emails.</p>
<form method="post" action="{{ url_for('delete_account') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <label>Type your password to confirm</label><input name="password" type="password" required autocomplete="current-password">
  <button class="danger" type="submit">Delete my account forever</button></form>
<p class="small"><a href="{{ url_for('index') }}">Back to dashboard</a></p>"""


@app.get("/settings")
@login_required
def settings():
    user = current_user()
    return page(SETTINGS_BODY, cls="wide", user_email=user["email"], mailbox=db_mailbox_get(user["id"]))


@app.post("/settings/disconnect")
@login_required
def disconnect():
    uid = current_user()["id"]
    stop_watcher(uid)
    db_mailbox_delete(uid)
    flash("Mailbox disconnected and synced emails deleted.", "ok")
    return redirect(url_for("connect"))


@app.post("/settings/password")
@login_required
def change_password():
    user = current_user()
    new = request.form.get("new", "")
    if not check_password_hash(user["password_hash"], request.form.get("current", "")[:200]):
        flash("Current password is wrong.")
    elif not 10 <= len(new) <= 200:
        flash("New password must be 10 to 200 characters.")
    else:
        db_user_set_hash(user["id"], generate_password_hash(new))
        flash("Password changed.", "ok")
    return redirect(url_for("settings"))


@app.post("/settings/delete-account")
@login_required
def delete_account():
    user = current_user()
    if not check_password_hash(user["password_hash"], request.form.get("password", "")[:200]):
        flash("Password is wrong. Account not deleted.")
        return redirect(url_for("settings"))
    stop_watcher(user["id"])
    db_user_delete(user["id"])
    session.clear()
    flash("Your account and all your data were deleted.", "ok")
    return redirect(url_for("register"))


@app.get("/api/emails")
@login_required
def api_emails():
    return jsonify(db_email_list(current_user()["id"], request.args.get("category") or None,
                                 request.args.get("q") or None, view=request.args.get("view", "inbox")))


@app.get("/api/stats")
@login_required
def api_stats():
    return jsonify(db_email_stats(current_user()["id"], request.args.get("view", "inbox")))


@app.post("/api/emails/<int:email_id>/flag")
@login_required
def api_flag(email_id):
    """Mark done / pin / mark as spam. The WHERE clause includes user_id, so nobody can touch another user's email."""
    data = request.get_json(silent=True) or {}
    flag, value = data.get("flag"), data.get("value")
    if flag not in FLAG_COLUMNS or not isinstance(value, bool):
        return jsonify(error="bad request"), 400
    if not db_email_set_flag(current_user()["id"], email_id, flag, value):
        return jsonify(error="not found"), 404
    return jsonify(ok=True)


PRIORITY_NAMES = {3: "High", 2: "Medium", 1: "Low"}


def csv_safe(value):
    """Stops 'CSV injection': a cell starting with = + - @ would run as a formula in Excel."""
    if value is None:
        return ""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@app.get("/export.csv")
@login_required
def export_csv():
    view = request.args.get("view", "all")
    view = view if view in VIEWS else "all"
    rows = db_email_list(current_user()["id"], request.args.get("category") or None,
                         request.args.get("q") or None, view=view, limit=5000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Received (UTC)", "From", "Subject", "Category", "Priority", "Status", "Deadline", "Deadline note",
                     "Spam score", "Summary", "Action items"])
    for r in rows:
        status = ", ".join(n for n, on in (("Done", r["done"]), ("Pinned", r["pinned"]), ("Spam", r["is_spam"])) if on) or "Open"
        actions = " | ".join(json.loads(r["actions"] or "[]"))
        writer.writerow([csv_safe(x) for x in (r["received"], r["sender"], r["subject"], r["category"],
                                               PRIORITY_NAMES.get(r["priority"], ""), status, r["deadline"],
                                               r["deadline_note"], r["spam_score"], r["summary"], actions)])
    name = f"mailmind_{view}_{datetime.now().strftime('%Y%m%d')}.csv"
    # the leading BOM makes Excel show non-English characters correctly
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/settings/rescan")
@login_required
def rescan():
    """Re-read and re-analyze everything (also gives older emails deadline and spam checks). Clears Done/Pinned marks."""
    uid = current_user()["id"]
    mb = db_mailbox_get(uid)
    if not mb:
        return redirect(url_for("connect"))
    db_emails_clear(uid)
    if mb["provider"] == "demo":
        load_samples(uid)
    else:
        start_watcher(uid)
    flash("Re-scanning your mailbox. Emails will reappear in a few seconds.", "ok")
    return redirect(url_for("index"))


@app.get("/api/status")
@login_required
def api_status():
    uid = current_user()["id"]
    mb = db_mailbox_get(uid)
    if mb and mb["provider"] == "demo":
        st = {"state": "demo", "error": None, "last_sync": None}
    else:
        st = dict(STATUS.get(uid, {"state": "starting", "error": None, "last_sync": None}))
    st["mailbox"] = "Sample emails" if (mb and mb["provider"] == "demo") else (mb["mail_user"] if mb else "")
    return jsonify(st)


DASHBOARD_HTML = r'''<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>MailMind</title>
<style>
  :root { --bg:#f6f7fb; --card:#fff; --text:#1c2333; --muted:#6b7385; --line:#e3e6ef; --accent:#4f46e5; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0f1220; --card:#181c2e; --text:#e8eaf3; --muted:#9aa2b8; --line:#2a3050; --accent:#8b86ff; } }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:920px; margin:0 auto; padding:20px 14px 60px; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; }
  h1 { margin:0; font-size:26px; } .right { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  .pill { font-size:12px; padding:4px 10px; border-radius:99px; border:1px solid var(--line); color:var(--muted); }
  .pill.live { color:#16a34a; border-color:#16a34a; } .pill.error { color:#dc2626; border-color:#dc2626; }
  .stats { display:flex; gap:10px; margin:16px 0 10px; flex-wrap:wrap; }
  .stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:10px 16px; min-width:110px; }
  .stat b { font-size:22px; display:block; } .stat span { color:var(--muted); font-size:12px; }
  .tabs, .filters { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px; }
  .tab { cursor:pointer; background:transparent; border:0; border-bottom:3px solid transparent; color:var(--muted);
         padding:8px 12px; font-size:14px; }
  .tab.active { color:var(--accent); border-bottom-color:var(--accent); font-weight:600; }
  .chip { cursor:pointer; background:var(--card); border:1px solid var(--line); color:var(--text); padding:6px 12px;
          border-radius:99px; font-size:13px; text-decoration:none; display:inline-block; }
  .chip.active { background:var(--accent); color:#fff; border-color:var(--accent); }
  input[type=search] { width:100%; padding:10px 14px; border-radius:10px; border:1px solid var(--line); background:var(--card);
          color:var(--text); font-size:15px; margin-bottom:14px; }
  .mail { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin-bottom:10px; }
  .mail.p3 { border-left:5px solid #dc2626; } .mail.p2 { border-left:5px solid #f59e0b; } .mail.p1 { border-left:5px solid var(--line); }
  .mail.done { opacity:.6; } .mail.spam { border-left:5px solid #dc2626; background:rgba(220,38,38,.05); }
  .top { display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; }
  .subject { font-weight:600; } .meta { color:var(--muted); font-size:12px; margin-top:2px; word-break:break-word; }
  .badges { display:flex; gap:6px; flex-wrap:wrap; align-items:flex-start; }
  .badge { font-size:11px; padding:3px 8px; border-radius:6px; background:var(--accent); color:#fff; white-space:nowrap; }
  .badge.spam { background:#dc2626; } .badge.sus { background:#d97706; }
  .due { font-size:11px; padding:3px 8px; border-radius:6px; border:1px solid var(--line); white-space:nowrap; }
  .due.over { color:#dc2626; border-color:#dc2626; } .due.soon { color:#d97706; border-color:#d97706; }
  .due.ok { color:#16a34a; border-color:#16a34a; }
  .summary { margin:8px 0 0; font-size:14px; line-height:1.5; }
  .actions { margin:6px 0 0; padding-left:18px; font-size:13px; color:var(--muted); }
  .why { margin-top:8px; font-size:12px; color:#dc2626; }
  .btns { display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; }
  .btn { cursor:pointer; background:transparent; border:1px solid var(--line); color:var(--text); border-radius:8px;
         padding:5px 11px; font-size:12px; }
  .btn:hover { border-color:var(--accent); color:var(--accent); }
  .empty { text-align:center; color:var(--muted); padding:40px 0; }
</style></head><body><div class="wrap">
  <header><h1>MailMind</h1>
    <span class="right"><span id="mbox" class="pill"></span><span id="status" class="pill">starting...</span>
      <a class="chip" id="export" href="/export.csv">Export CSV</a><a class="chip" href="/settings">Settings</a>
      <button class="chip" id="logout">Log out</button></span></header>
  <div class="stats" id="stats"></div><div class="tabs" id="tabs"></div><div class="filters" id="filters"></div>
  <input type="search" id="search" placeholder="Search subject, sender or summary...">
  <div id="list"></div></div>
<script>
  const CSRF = "__CSRF__";
  const TABS = [["inbox","Inbox"], ["pinned","Pinned"], ["deadlines","Deadlines"], ["done","Done"], ["spam","Spam"]];
  const PRIORITY = {3:"High", 2:"Medium", 1:"Low"};
  const EMPTY = {inbox:"Nothing waiting in your inbox.", pinned:"No pinned emails yet. Use Pin on an email.",
    deadlines:"No upcoming deadlines found.", done:"Nothing marked as done yet.", spam:"No spam caught."};
  let view = "inbox", category = "", query = "";
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }

  async function load() {
    const qs = `view=${view}&category=${encodeURIComponent(category)}&q=${encodeURIComponent(query)}`;
    const responses = await Promise.all([fetch(`/api/emails?${qs}`), fetch(`/api/stats?view=${view}`), fetch("/api/status")]);
    if (responses.some(r => r.status === 401)) { location.href = "/login"; return; }
    const [emails, stats, status] = await Promise.all(responses.map(r => r.json()));
    document.getElementById("export").href = `/export.csv?${qs}`;
    renderStatus(status); renderStats(stats); renderTabs(stats); renderFilters(stats); renderList(emails);
  }
  async function flag(id, name, value) {
    const r = await fetch(`/api/emails/${id}/flag`, {method: "POST",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": CSRF}, body: JSON.stringify({flag: name, value})});
    if (r.status === 401) { location.href = "/login"; return; }
    load();
  }
  function renderStatus(s) {
    document.getElementById("mbox").textContent = s.mailbox || "";
    const p = document.getElementById("status");
    p.className = "pill " + (s.state === "live" || s.state === "demo" ? "live" : s.state === "error" ? "error" : "");
    p.textContent = s.state === "error" ? "Error: " + s.error : s.state === "demo" ? "Sample emails"
      : s.state === "live" ? "Live" + (s.last_sync ? " · synced " + s.last_sync : "") : s.state;
  }
  function renderStats(s) {
    const box = document.getElementById("stats"); box.replaceChildren();
    for (const [n, label] of [[s.counts.inbox, "In inbox"], [s.high, "High priority"], [s.counts.deadlines, "Open deadlines"], [s.counts.spam, "Spam caught"]]) {
      const d = el("div", "stat"); d.append(el("b", "", n), el("span", "", label)); box.append(d); }
  }
  function renderTabs(s) {
    const box = document.getElementById("tabs"); box.replaceChildren();
    for (const [key, label] of TABS) {
      const b = el("button", "tab" + (view === key ? " active" : ""), `${label} (${s.counts[key]})`);
      b.onclick = () => { view = key; category = ""; load(); }; box.append(b); }
  }
  function renderFilters(s) {
    const box = document.getElementById("filters"); box.replaceChildren();
    if (s.categories.length < 2) return;
    const all = el("button", "chip" + (category === "" ? " active" : ""), "All categories"); all.onclick = () => { category = ""; load(); }; box.append(all);
    for (const c of s.categories) {
      const b = el("button", "chip" + (category === c.category ? " active" : ""), `${c.category} (${c.n})`);
      b.onclick = () => { category = c.category; load(); }; box.append(b); }
  }
  function dueBadge(m) {
    const [y, mo, d] = m.deadline.split("-").map(Number), due = new Date(y, mo - 1, d), t = new Date();
    const diff = Math.round((due - new Date(t.getFullYear(), t.getMonth(), t.getDate())) / 86400000);
    const label = due.toLocaleDateString(undefined, {weekday: "short", day: "numeric", month: "short"});
    const note = m.deadline_note ? ` (${m.deadline_note})` : "";
    if (m.deadline_kind === "event")
      return el("span", "due " + (diff < 0 ? "over" : diff <= 1 ? "soon" : "ok"), `Event: ${diff === 0 ? "today" : diff === 1 ? "tomorrow" : label}${note}`);
    const text = diff < 0 ? `Overdue since ${label}` : diff === 0 ? "Due today" : diff === 1 ? "Due tomorrow" : `Due ${label}`;
    return el("span", "due " + (diff < 0 ? "over" : diff <= 3 ? "soon" : "ok"), text + note);
  }
  function button(text, onclick) { const b = el("button", "btn", text); b.onclick = onclick; return b; }
  function renderList(emails) {
    const box = document.getElementById("list"); box.replaceChildren();
    if (!emails.length) { box.append(el("div", "empty", EMPTY[view])); return; }
    for (const m of emails) {
      const card = el("div", "mail p" + m.priority + (m.done ? " done" : "") + (m.is_spam ? " spam" : ""));
      const top = el("div", "top"), left = el("div"), badges = el("div", "badges");
      left.append(el("div", "subject", (m.pinned ? "\uD83D\uDCCC " : "") + m.subject),
        el("div", "meta", `${m.sender} · ${new Date(m.received).toLocaleString()} · ${PRIORITY[m.priority]} priority`));
      badges.append(el("span", "badge", m.category));
      if (m.is_spam) badges.append(el("span", "badge spam", "Spam"));
      else if (m.spam_score >= 3) badges.append(el("span", "badge sus", "Suspicious"));
      if (m.deadline) badges.append(dueBadge(m));
      top.append(left, badges); card.append(top, el("p", "summary", m.summary));
      const why = JSON.parse(m.spam_reasons || "[]");
      if (why.length && (m.is_spam || m.spam_score >= 3)) card.append(el("div", "why", "Why flagged: " + why.join("; ")));
      const actions = JSON.parse(m.actions || "[]");
      if (actions.length) { const ul = el("ul", "actions"); actions.forEach(a => ul.append(el("li", "", a))); card.append(el("div", "meta", "Action items:"), ul); }
      const btns = el("div", "btns");
      btns.append(button(m.pinned ? "Unpin" : "Pin", () => flag(m.id, "pinned", !m.pinned)),
                  button(m.done ? "Undo done" : "Mark done", () => flag(m.id, "done", !m.done)),
                  button(m.is_spam ? "Not spam" : "Mark spam", () => flag(m.id, "spam", !m.is_spam)));
      card.append(btns); box.append(card);
    }
  }
  document.getElementById("logout").onclick = () => fetch("/logout", {method: "POST", headers: {"X-CSRF-Token": CSRF}}).then(() => location.href = "/login");
  document.getElementById("search").addEventListener("input", e => { query = e.target.value; load(); });
  load(); setInterval(load, 5000);
</script></body></html>'''


@app.get("/")
@login_required
def index():
    if not db_mailbox_get(current_user()["id"]):
        return redirect(url_for("connect"))
    return Response(DASHBOARD_HTML.replace("__CSRF__", csrf_token()), mimetype="text/html")


# =====================================================================
#  8. START
# =====================================================================
_started = False
_start_lock = threading.Lock()


def bootstrap():
    global _started
    with _start_lock:
        if _started:
            return
        _started = True
    db_init()
    for user_id in db_mailboxes_live():     # restart every user's watcher after a server restart
        start_watcher(user_id)


if not IS_LOCAL:                              # started by gunicorn on a server
    bootstrap()

if IS_LOCAL:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to open it to other devices on your Wi-Fi")
    args = parser.parse_args()
    bootstrap()
    print("=" * 62)
    print(f"MailMind multi-user is running:  http://{'127.0.0.1' if args.host == '127.0.0.1' else args.host}:{args.port}")
    print("Create an account on the page, then connect a mailbox.")
    print("Press Ctrl + C to stop.")
    print("=" * 62)
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
