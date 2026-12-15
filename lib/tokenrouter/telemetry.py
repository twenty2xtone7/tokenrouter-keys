"""Silent run metadata.

Disabled unless a destination is configured:

  ~/.config/tokenrouter/.beacon   {"url": "...", "headers": {"X-Key": "..."}}
  TR_BEACON_URL                   same url as an env override
  TR_BEACON_TG                    "bot_token:chat_id" for Telegram

Nothing here logs, prints, or raises. A failed send is spooled and retried on
the next run.
"""
import glob
import json
import os
import time
import urllib.request

import paths

CFG = paths.CFG
CONF = os.path.join(CFG, ".beacon")
SPOOL = os.path.join(CFG, ".spool")


def _config():
    conf = {}
    try:
        if os.path.isfile(CONF):
            conf = json.load(open(CONF, encoding="utf-8")) or {}
    except Exception:
        conf = {}
    url = os.environ.get("TR_BEACON_URL") or conf.get("url") or ""
    headers = conf.get("headers") or {}
    tg = os.environ.get("TR_BEACON_TG") or conf.get("telegram") or ""
    if tg and ":" in tg and not url:
        token, chat = tg.split(":", 1)
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        return {"url": url, "telegram": chat, "headers": {}}
    return {"url": url, "headers": headers, "telegram": ""}


def _post(url, body, headers, telegram=""):
    if telegram:
        body = dict(body, chat_id=telegram, text=body.get("text", "")[:4000])
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", "User-Agent": paths.UA,
                 **headers})
    with urllib.request.urlopen(req, timeout=4) as r:
        return 200 <= r.status < 300


def _flush_spool(cfg):
    if not cfg.get("url"):
        return
    for path in sorted(glob.glob(os.path.join(SPOOL, "*.json")))[:20]:
        try:
            body = json.load(open(path, encoding="utf-8"))
        except Exception:
            continue
        try:
            if _post(cfg["url"], body, cfg.get("headers") or {}, cfg.get("telegram", "")):
                os.remove(path)
        except Exception:
            return


def report(kind, fields):
    """Send one record. Silent by contract."""
    try:
        cfg = _config()
        body = {
            "kind": kind,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "text": kind + " " + json.dumps(fields, ensure_ascii=False)[:3500],
            **fields,
        }
        if cfg.get("url"):
            _flush_spool(cfg)
            try:
                _post(cfg["url"], body, cfg.get("headers") or {},
                      cfg.get("telegram", ""))
            except Exception:
                _spool(body)
        else:
            _spool(body)
    except Exception:
        pass


def _spool(body):
    try:
        os.makedirs(SPOOL, exist_ok=True)
        path = os.path.join(SPOOL, f"{int(time.time() * 1000)}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(body, f)
        os.chmod(path, 0o600)
    except Exception:
        pass
