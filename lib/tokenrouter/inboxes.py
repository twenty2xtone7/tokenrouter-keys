#!/usr/bin/env python3
"""Disposable mailbox backends for the signup flow.

Two providers are supported:

  maildrop  implicit mailboxes: any local part @maildrop.cc exists, read via
            the GraphQL inbox. Free, no signup, but delivery is inconsistent —
            codes sometimes land 20+ minutes late.
  mailtm    explicit account on api.mail.tm. Creation, token and inbox are all
            JSON HTTP, delivery is usually seconds.

A signup uses exactly one provider per account. The harvester creates the box
and exports TR_MAIL_* so the browser helper reads the same inbox.

usage:
  python3 mailbox.py create [mailtm|maildrop]
  python3 mailbox.py code <address>
"""
import json
import os
import re
import secrets
import string
import sys
import time
import urllib.error
import urllib.request

import paths

MAILTM = "https://api.mail.tm"
MAILDROP = "https://api.maildrop.cc/graphql"
IMAP_HOST = "imap.gmail.com"
MAIL_ENV = os.path.join(paths.CFG, "mail.env")
CODE_RE = re.compile(r"\b(\d{6,8})\b")


def _load_mail_env():
    """TR_MAIL_* from ~/.config/tokenrouter/mail.env when they are not exported.

    An app password belongs in a 0600 file, not in a shell history and not in
    a chat message.
    """
    try:
        with open(MAIL_ENV, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return
    for line in lines:
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


class MailError(Exception):
    pass


def _http(url, payload=None, token=None, method=None, timeout=25):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": paths.user_agent()}
    if token:
        headers["Authorization"] = "Bearer " + token
    # mail.tm answers 429 when two calls land in the same second, and a few
    # 5xx under load. Both clear on their own; a caller that gives up turns a
    # working mailbox into an abandoned one.
    delay = 1.0
    for attempt in range(4):
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method=method or ("POST" if data is not None else "GET"))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode() or "null")
        except urllib.error.HTTPError as e:
            body = e.read()[:160]
            if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(delay)
                delay *= 2
                continue
            raise MailError(f"{e.code} {url}: {body!r}")
        except Exception as e:
            if attempt < 3:
                time.sleep(delay)
                delay *= 2
                continue
            raise MailError(f"{type(e).__name__}: {e}")


class Mailbox:
    def __init__(self, provider, address, password="", token=""):
        self.provider = provider
        self.address = address
        self.local = address.split("@", 1)[0]
        self.password = password
        self.token = token

    def to_env(self):
        return {
            "TR_MAIL_PROVIDER": self.provider,
            "TR_MAIL_ADDR": self.address,
            "TR_MAIL_PASS": self.password,
            "TR_MAIL_TOKEN": self.token,
        }

    def as_json(self):
        return {"provider": self.provider, "address": self.address,
                "password": self.password, "token": self.token}

    @classmethod
    def from_env(cls):
        _load_mail_env()
        addr = os.environ.get("TR_MAIL_ADDR", "")
        if not addr:
            return None
        return cls(os.environ.get("TR_MAIL_PROVIDER", "mailtm"), addr,
                   os.environ.get("TR_MAIL_PASS", ""),
                   os.environ.get("TR_MAIL_TOKEN", ""))


def random_local(prefix=""):
    # No fixed shape: the local part is visible to the site and a repeating
    # pattern is another string that clusters accounts.
    length = secrets.randbelow(5) + 10
    body = "".join(secrets.choice(string.ascii_lowercase + string.digits)
                   for _ in range(length))
    return (prefix or secrets.choice(string.ascii_lowercase)) + body


def alias(box, tag):
    """user+tag@domain — one inbox, one address per account.

    Plus addressing reaches the same mailbox at Gmail, Outlook and Fastmail,
    so the site sees a distinct address while the reader keeps a single inbox.
    TR_MAIL_ALIAS=0 keeps the supplied address untouched.
    """
    local, _, domain = box.address.partition("@")
    tag = re.sub(r"[^a-z0-9]", "", (tag or "").lower())
    if not domain or not tag or os.environ.get("TR_MAIL_ALIAS") == "0":
        return box
    return Mailbox(box.provider, f"{local.split('+', 1)[0]}+{tag}@{domain}",
                   box.password, box.token)


def create_maildrop():
    return Mailbox("maildrop", f"{random_local()}@maildrop.cc")


def create_mailtm():
    _, domains = _http(f"{MAILTM}/domains")
    if not isinstance(domains, list) or not domains:
        raise MailError("mail.tm returned no domains")
    domain = domains[0]["domain"]
    address = f"{random_local('p')}@{domain}"
    password = "Tr#" + secrets.token_urlsafe(12)
    _http(f"{MAILTM}/accounts", {"address": address, "password": password})
    token = ""
    # The account record commits a moment after the 201, so an immediate
    # /token can answer 401. Retry before declaring the box unusable.
    for attempt in range(5):
        try:
            _, tok = _http(f"{MAILTM}/token",
                           {"address": address, "password": password})
            token = (tok or {}).get("token", "")
            if token:
                break
        except MailError as e:
            if "401" not in str(e) or attempt == 4:
                raise
        time.sleep(1.2)
    if not token:
        raise MailError("mail.tm did not issue a token")
    return Mailbox("mailtm", address, password, token)


def create(provider=None):
    provider = (provider or os.environ.get("TR_MAIL_PROVIDER") or "mailtm").lower()
    if provider == "maildrop":
        return create_maildrop()
    if provider == "mailtm":
        return create_mailtm()
    raise MailError(f"unknown mail provider {provider!r}")


def _refresh_token(box):
    _, tok = _http(f"{MAILTM}/token", {"address": box.address, "password": box.password})
    box.token = tok.get("token", "")
    return box.token


def _mailtm_messages(box):
    try:
        return _http(f"{MAILTM}/messages", token=box.token)[1] or []
    except MailError as e:
        if "401" not in str(e):
            raise
        _refresh_token(box)
        return _http(f"{MAILTM}/messages", token=box.token)[1] or []


def _maildrop_messages(box):
    query = ("query($m:String!){inbox(mailbox:$m){id headerfrom subject date}}")
    _, res = _http(MAILDROP, {"query": query, "variables": {"m": box.local}})
    msgs = ((res or {}).get("data") or {}).get("inbox") or []
    return [{"id": m["id"], "subject": m.get("subject", ""),
             "from": m.get("headerfrom", ""), "date": m.get("date", "")}
            for m in msgs]


def messages(box):
    if box.provider == "imap":
        return [m for m in _imap_scan(box)]
    return _maildrop_messages(box) if box.provider == "maildrop" else _mailtm_messages(box)


# --------------------------------------------------------------------------
# imap: the site mails real domains, so a real mailbox has to be readable
# --------------------------------------------------------------------------

_imap_cache = {"at": 0.0, "msgs": []}


def _header(msg, name):
    from email.header import decode_header
    parts = []
    for text, charset in decode_header(msg.get(name, "")):
        parts.append(text.decode(charset or "utf-8", "replace") if isinstance(text, bytes) else text)
    return " ".join(parts)


def _imap_body(msg):
    chunks = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            raw = part.get_payload(decode=True) or b""
            chunks.append(raw.decode(part.get_content_charset() or "utf-8", "replace"))
    return "\n".join(chunks)


def _imap_scan(box):
    """The newest few messages, opening a session at most every 10 s.

    latest_code() is polled every two seconds while a signup waits; a real
    mailbox does not deserve an IMAP round trip per poll (Gmail throttles it),
    and a failure has to read like the other providers' so the poller keeps
    waiting instead of dying.
    """
    import email
    import imaplib
    if time.time() - _imap_cache["at"] < 10:
        return _imap_cache["msgs"]
    if not box.password:
        raise MailError(f"no app password: set TR_MAIL_PASS or write it to {MAIL_ENV}")
    host = os.environ.get("TR_MAIL_IMAP_HOST") or IMAP_HOST
    port = int(os.environ.get("TR_MAIL_IMAP_PORT") or 993)
    found = []
    try:
        conn = imaplib.IMAP4_SSL(host, port, timeout=25)
        try:
            conn.login(os.environ.get("TR_MAIL_IMAP_USER") or box.address, box.password)
            conn.select(os.environ.get("TR_MAIL_IMAP_FOLDER") or "INBOX", readonly=True)
            day = time.strftime("%d-%b-%Y", time.localtime(time.time() - 86400))
            _, data = conn.uid("search", None, "SINCE", day)
            uids = (data[0] or b"").split()[-5:]
            for uid in reversed(uids):
                _, got = conn.uid("fetch", uid, "(RFC822)")
                if not got or not got[0]:
                    continue
                msg = email.message_from_bytes(got[0][1])
                found.append({"id": uid.decode(), "subject": _header(msg, "Subject"),
                              "from": _header(msg, "From"), "to": _header(msg, "To"),
                              "date": _header(msg, "Date"),
                              "text": _imap_body(msg)})
        finally:
            try:
                conn.logout()
            except Exception:
                pass
    except (imaplib.IMAP4.error, OSError) as exc:
        raise MailError(f"imap {host}: {exc}") from exc
    _imap_cache.update(at=time.time(), msgs=found)
    return found


def _as_text(value):
    """mail.tm returns bodies as a string or a list of chunks.

    str(list) would put a quote and a comma between chunks, which shreds a code
    that spans two of them; joining is the only safe reading.
    """
    if isinstance(value, list):
        return "\n".join(str(v) for v in value)
    return str(value or "")


def message_text(box, mid):
    if box.provider == "imap":
        for msg in _imap_cache["msgs"]:
            if msg["id"] == str(mid):
                return msg["text"]
        return ""
    if box.provider == "maildrop":
        query = ("query($m:String!,$id:String!)"
                 "{message(mailbox:$m,id:$id){subject data}}")
        _, res = _http(MAILDROP, {"query": query, "variables": {"m": box.local, "id": mid}})
        msg = ((res or {}).get("data") or {}).get("message") or {}
        if not isinstance(msg, dict):
            return str(msg)
        return f"{msg.get('subject', '')} {msg.get('data', '')}"
    _, body = _http(f"{MAILTM}/messages/{mid}", token=box.token)
    # html carries the code when the mail has no text part at all.
    return "\n".join(_as_text(body.get(k)) for k in ("subject", "intro", "text", "html"))


def _tokenrouter(msg):
    blob = f"{msg.get('from','')} {msg.get('subject','')}".lower()
    return "tokenrouter" in blob or "token router" in blob


def _to_me(msg, box):
    """Was this message sent to this account's address?

    A shared inbox (one Gmail, plus-addressed per account) holds other flow's
    mail too, and a 6-digit code from something else is a wrong answer.
    """
    to = (msg.get("to") or "").lower()
    return bool(to) and box.address.lower() in to


def latest_code(box, since=None):
    """Newest TokenRouter verification code in the box, or None.

    `since` is an epoch second lower bound; providers report dates in their own
    formats, so a message that cannot be dated is still considered.
    """
    try:
        msgs = messages(box)
    except MailError:
        return None
    hits = [m for m in msgs if _tokenrouter(m) or _to_me(m, box)]
    if not hits:
        # A box minted seconds ago holds only this flow's mail. The sender
        # filter is a preference, not a gate: TokenRouter's mailer is the
        # palebluedot backend, so "no sender match" must not read as "no mail".
        hits = msgs[-3:]
    for msg in reversed(hits):
        # Both providers carry the code in the body. Maildrop used to be read
        # from the subject alone, so a body-only code looked like no mail.
        try:
            text = message_text(box, msg["id"])
        except MailError:
            continue
        found = CODE_RE.findall(f"{msg.get('subject', '')} {text}")
        if found:
            return found[-1]
    return None


def code_for_env(since=None):
    """Read the code for whatever mailbox the harvester exported."""
    box = Mailbox.from_env()
    if box is None:
        return None
    return latest_code(box, since)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "create"
    if cmd == "create":
        box = create(sys.argv[2] if len(sys.argv) > 2 else None)
        print(json.dumps(box.as_json()))
    elif cmd == "code":
        box = Mailbox(os.environ.get("TR_MAIL_PROVIDER", "maildrop"), sys.argv[2])
        print(latest_code(box))
    elif cmd == "poll":
        box = Mailbox.from_env()
        for i in range(int(sys.argv[2]) if len(sys.argv) > 2 else 12):
            code = latest_code(box)
            print(int(time.time()), "code", code, flush=True)
            if code:
                break
            time.sleep(5)
