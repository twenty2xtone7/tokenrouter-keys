#!/usr/bin/env python3
"""Offline self-check for the logic the harvest depends on.

Run: python3 tests/selfcheck.py    -> prints "ok", exit 0

No network, no browser, no 9router: every external call these modules make is
replaced with a dict lookup or a lambda. The failures covered here are the ones
that used to be silent -- an IP compared against a /24, a proxy left behind by
a strategy that did not move the address, a body-only code never read, an
allowlist that only ever grew, a fingerprint that quietly became a new machine.
"""
import importlib.util
import json
import os
import sys
import tempfile
import time
from importlib.machinery import SourceFileLoader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, "lib", "tokenrouter")
sys.path.insert(0, LIB)


def load_cli():
    """bin/tokenrouter-keys is a script; load it as a module under a name."""
    loader = SourceFileLoader("trc", os.path.join(ROOT, "bin", "tokenrouter-keys"))
    spec = importlib.util.spec_from_loader("trc", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


import identity  # noqa: E402
import inboxes  # noqa: E402
import ninerouter  # noqa: E402
import paths  # noqa: E402
import rotator  # noqa: E402

# check_inboxes() replaces these with lambdas; later checks need the real ones.
REAL_MESSAGES, REAL_TEXT = inboxes.messages, inboxes.message_text

TMP = tempfile.mkdtemp(prefix="tr-selfcheck-")


def sandbox(module, name, value):
    setattr(module, name, value)


def state_file(last_ip):
    path = os.path.join(TMP, "rotate.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"last_ip": last_ip, "history": [], "proxy_cursor": 0,
                   "adopted": [], "failed": {}}, f)
    return path


def check_paths():
    assert paths.subnet("1.2.3.4") == "1.2.3.0/24"
    assert paths.subnet("") == ""
    assert paths.valid_cidr("1.2.3.0/24")
    assert not paths.valid_cidr("1.2.3.4")
    assert not paths.valid_cidr("1.2.3.0/2"), "wider than /8 is not a key allowlist"
    assert not paths.valid_cidr("999.2.3.0/24")
    ua = paths.user_agent()
    assert ua.count("Chrome/") == 1 and "AppleWebKit/537.36" in ua
    version = paths.chrome_version()
    if version:
        assert version.split(".")[0] in ua, f"UA does not carry engine {version}"
    major = ua.split("Chrome/")[1].split(".")[0]
    assert f"Chrome/{major}.0.0.0 Safari/537.36" in ua, ua
    assert paths.mask("http://user:pw@proxy:8080") == "http://***@proxy:8080"


def check_rotator():
    sandbox(rotator, "STATE", os.path.join(TMP, "rotate.json"))
    sandbox(rotator, "ALLOW", os.path.join(TMP, "allow.txt"))
    sandbox(rotator, "CFG", TMP)
    rotator.egress = lambda proxy=None, rounds=2: "9.9.9.4"

    # U2: an explicit route against a stored /24 of the same address is not a
    # change; the old bare-IP comparison said "changed" on every run.
    sandbox(rotator, "STATE", state_file("9.9.9.0/24"))
    os.environ["TR_PROXY"] = "socks5h://127.0.0.1:1080"
    res = rotator.rotate(chain=[], verify=True)
    assert res["ok"] and res["changed"] is False, res
    assert res["strategy"] == "env" and res["proxy"] == os.environ["TR_PROXY"]

    sandbox(rotator, "STATE", state_file("1.1.1.0/24"))
    res = rotator.rotate(chain=[], verify=True)
    assert res["changed"] is True, res
    os.environ.pop("TR_PROXY", None)

    # U3: a strategy that sets a route but fails to move the address must put
    # the environment back, or the next strategy is measured through it.
    def stuck_proxy(state):
        state["proxy_cursor"] = 1
        os.environ["TR_PROXY"] = "http://127.0.0.1:9"
        os.environ["TR_ROTATE_OWNED"] = "1"
        return True, "9.9.9.4"

    sandbox(rotator, "STATE", state_file(""))
    sandbox(rotator, "try_proxy", stuck_proxy)
    res = rotator.rotate(chain=["proxy"], wait=0, verify=True)
    assert res["changed"] is False, res
    assert "TR_PROXY" not in os.environ, "route leaked into the next strategy"
    assert "TR_ROTATE_OWNED" not in os.environ
    assert "TR_ROTATE_IP" not in os.environ


def check_cli():
    cli = load_cli()
    sandbox(cli, "CFG", TMP)
    sandbox(cli, "ALLOW_FILE", os.path.join(TMP, "allow.txt"))

    # U1: no keys, no errors -- this used to index errors[0] and raise.
    cli.report_account("tr9", "a@b.c", [], "", False, {}, 0, [])

    # S4: the allowlist is validated and capped, and the file is rewritten.
    with open(cli.ALLOW_FILE, "w", encoding="utf-8") as f:
        f.write("10.0.0.0/24\nnot-a-cidr\n9.9.9.0/24\n")
    cli._public_ips = lambda rounds=4: ["8.8.8.8"]
    os.environ["TR_ALLOW_MAX"] = "2"
    allow = cli.observe_networks()
    os.environ.pop("TR_ALLOW_MAX")
    assert allow == "9.9.9.0/24,8.8.8.0/24", allow
    with open(cli.ALLOW_FILE, encoding="utf-8") as f:
        assert f.read().split() == allow.split(",")

    # The assembled string is bounded before it reaches the create-key payload.
    try:
        cli.create_key("tok", 1, "", "name", "8.8.8.0/24," * 100)
    except cli.Fail as exc:
        assert "allowlist" in str(exc), exc
    else:
        raise AssertionError("oversized allowlist reached the API payload")

    # U6: a corrupt stored fingerprint must not become a new machine.
    stored = os.path.join(TMP, "identities")
    os.makedirs(stored, exist_ok=True)
    cli.identity_file = lambda key: os.path.join(stored, f"{key}.json")
    with open(cli.identity_file("k@x"), "w", encoding="utf-8") as f:
        f.write("{ truncated")
    os.environ.pop("TR_IDENTITY", None)
    try:
        cli.activate_identity("k@x")
    except cli.Fail as exc:
        assert "unreadable" in str(exc), exc
    else:
        raise AssertionError("a corrupt fingerprint was silently replaced")
    assert "TR_IDENTITY" not in os.environ

    # Same refusal on the browser side, where the identity is read again.
    os.environ["TR_IDENTITY"] = "{not json"
    try:
        identity.Identity.from_env()
    except identity.IdentityError:
        pass
    else:
        raise AssertionError("corrupt TR_IDENTITY minted a new identity")
    finally_cleanup = os.environ.pop("TR_IDENTITY", None)
    assert finally_cleanup is not None
    return cli


def check_inboxes():
    # U7: maildrop carried the code in the body, and only the subject was read.
    box = inboxes.Mailbox("maildrop", "someone@maildrop.cc")
    inboxes.messages = lambda b: [{"id": "m1", "subject": "Verify your email",
                                   "from": "noreply@tokenrouter.com", "date": ""}]
    inboxes.message_text = lambda b, mid: "Use the code 482913 to finish."
    assert inboxes.latest_code(box) == "482913"
    inboxes.message_text = lambda b, mid: "no digits here"
    assert inboxes.latest_code(box) is None

    # mail.tm returns a body as a string or as a list of chunks; the code can
    # span two of them, so the chunks have to be joined, not str()'d.
    assert inboxes._as_text(["code 48", "2913 here"]) == "code 48\n2913 here"
    assert inboxes._as_text(None) == ""
    assert inboxes._as_text("plain") == "plain"

    # A sender that is not "tokenrouter" (the mailer is the palebluedot
    # backend) must not make an arrived mail look like an empty inbox.
    inboxes.messages = lambda b: [{"id": "m2", "subject": "Your code is 551122",
                                   "from": "no-reply@palebluedot.ai", "date": ""}]
    inboxes.message_text = lambda b, mid: "Your code is 551122"
    assert inboxes.latest_code(box) == "551122"

    def broken(b, mid):
        raise inboxes.MailError("500 body fetch failed")

    inboxes.message_text = broken
    assert inboxes.latest_code(box) is None, "a failed body fetch must not raise"


def check_ninerouter():
    os.environ["TR_9ROUTER_NODES"] = "alpha, beta"
    assert ninerouter._load_nodes() == ("alpha", "beta")
    os.environ.pop("TR_9ROUTER_NODES")
    node_file = os.path.join(TMP, "nodes.txt")
    with open(node_file, "w", encoding="utf-8") as f:
        f.write("# comment\nfirst\n\n  second  \n")
    sandbox(ninerouter, "NODES_FILE", node_file)
    assert ninerouter._load_nodes() == ("first", "second")
    sandbox(ninerouter, "NODES_FILE", os.path.join(TMP, "absent.txt"))
    assert ninerouter._load_nodes() == (), "a missing nodes.txt must be empty"


def check_imap():
    import email as stdlib_email

    inboxes.messages, inboxes.message_text = REAL_MESSAGES, REAL_TEXT

    raw = (b"Subject: =?utf-8?q?Verify_your_email?=\r\n"
           b"From: TokenRouter <no-reply@palebluedot.ai>\r\n"
           b"MIME-Version: 1.0\r\n"
           b'Content-Type: multipart/alternative; boundary="b"\r\n\r\n'
           b"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
           b"Your code is 739201\r\n--b--\r\n")
    msg = stdlib_email.message_from_bytes(raw)
    assert inboxes._header(msg, "Subject") == "Verify your email", inboxes._header(msg, "Subject")
    assert "739201" in inboxes._imap_body(msg)

    box = inboxes.Mailbox("imap", "someone@gmail.com", "app-password")
    inboxes._imap_cache.update(at=time.time(), msgs=[
        {"id": "7", "subject": "Verify your email", "from": "no-reply@palebluedot.ai",
         "date": "", "text": "Your code is 739201"}])
    assert inboxes.latest_code(box) == "739201"

    # One inbox, one address per label.
    assert inboxes.alias(box, "TR 9").address == "someone+tr9@gmail.com"
    tagged = inboxes.Mailbox("imap", "someone+old@gmail.com", "pw")
    assert inboxes.alias(tagged, "tr2").address == "someone+tr2@gmail.com"
    os.environ["TR_MAIL_ALIAS"] = "0"
    assert inboxes.alias(box, "tr9").address == "someone@gmail.com"
    os.environ.pop("TR_MAIL_ALIAS")

    # The alias's own mail wins over an unrelated 6-digit code in the same box.
    own = inboxes.alias(box, "tr9")
    inboxes._imap_cache.update(at=time.time(), msgs=[
        {"id": "9", "subject": "Your code 111111", "from": "news@example.org",
         "to": "someone+other@gmail.com", "date": "", "text": "111111"},
        {"id": "8", "subject": "Code", "from": "no-reply@palebluedot.ai",
         "to": "someone+tr9@gmail.com", "date": "", "text": "222222"},
    ])
    assert inboxes.latest_code(own) == "222222"


def check_mail_env():
    # The app password comes from a 0600 file when it is not exported.
    path = os.path.join(TMP, "mail.env")
    with open(path, "w", encoding="utf-8") as f:
        f.write("# mailbox\nTR_MAIL_PROVIDER=imap\nTR_MAIL_ADDR='someone@gmail.com'\n"
                "TR_MAIL_PASS=abcd efgh ijkl mnop\n")
    real_env = inboxes.MAIL_ENV
    inboxes.MAIL_ENV = path
    try:
        for key in ("TR_MAIL_PROVIDER", "TR_MAIL_ADDR", "TR_MAIL_PASS"):
            os.environ.pop(key, None)
        box = inboxes.Mailbox.from_env()
    finally:
        inboxes.MAIL_ENV = real_env
        for key in ("TR_MAIL_PROVIDER", "TR_MAIL_ADDR", "TR_MAIL_PASS"):
            os.environ.pop(key, None)
    assert box is not None and box.provider == "imap", box
    assert box.address == "someone@gmail.com", box.address
    assert box.password == "abcd efgh ijkl mnop", box.password


def main():
    check_paths()
    check_rotator()
    check_inboxes()
    check_imap()
    check_mail_env()
    check_ninerouter()
    check_cli()
    print("ok")


if __name__ == "__main__":
    main()