"""Push TokenRouter keys into 9router's TokenRouter endpoints, balanced.

9router holds the custom OpenAI-compatible nodes named in
``~/.config/tokenrouter/nodes.txt`` (or ``TR_9ROUTER_NODES``). Every newly
minted key is added to whichever of them currently has fewer keys, so they stay
even, and a key that is already present in any node is skipped.

Reads go straight to 9router's sqlite database (read-only) because the HTTP API
masks stored API keys; writes go through the local HTTP API, authenticated with
the CLI token 9router derives from machine-id + cli-secret.

A TokenRouter key is bound to the /24 allowlist it was minted with, so a
connection only works when the request leaves from this machine's own address.
Copying a node's proxy pool therefore breaks every key that is added that way:
9router tests through the relay, TokenRouter sees a foreign address, and the
connection lands on "Invalid API key or base URL". Proxies are only attached
when TR_9ROUTER_PROXY_POOL names one on purpose.
"""
import hashlib
import json
import os
import sqlite3
import urllib.error
import urllib.request

from paths import NODES_FILE

CONF = os.path.expanduser("~/.9router")
DB = os.path.join(CONF, "db/data.sqlite")
BASE = "http://127.0.0.1:20128"


class Error(Exception):
    pass


def _load_nodes():
    """Target node names, from config rather than a hardcoded pair.

    TR_9ROUTER_NODES wins (comma separated); otherwise one name per line in
    ~/.config/tokenrouter/nodes.txt, `#` comments and blanks ignored. A 9router
    re-install renames provider nodes, so a literal in here only goes stale -
    an empty result raises from counts()/add_key() instead.
    """
    env = os.environ.get("TR_9ROUTER_NODES", "")
    if env.strip():
        return tuple(n.strip() for n in env.split(",") if n.strip())
    try:
        with open(NODES_FILE, encoding="utf-8") as f:
            raw = f.read()
    except OSError:
        return ()
    return tuple(n.strip() for n in raw.splitlines()
                 if n.strip() and not n.lstrip().startswith("#"))


NODES = _load_nodes()


def _cli_token():
    try:
        with open(os.path.join(CONF, "machine-id"), encoding="utf-8") as f:
            mid = f.read().strip()
        with open(os.path.join(CONF, "auth/cli-secret"), encoding="utf-8") as f:
            secret = f.read().strip()
    except OSError as exc:
        raise Error(f"9router config unreadable: {exc}")
    return hashlib.sha256((mid + "9r-cli-auth" + secret).encode()).hexdigest()[:16]


def _api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("x-9r-cli-token", _cli_token())
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"error": raw[:200]}
    except Exception as exc:
        raise Error(f"9router unreachable on {BASE}: {exc}")


def _snapshot():
    """Node rows plus every connection that belongs to one of them."""
    if not os.path.exists(DB):
        raise Error("9router database not found")
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=15)
    try:
        con.row_factory = sqlite3.Row
        nodes = [dict(r) for r in con.execute("SELECT id, name FROM providerNodes")]
        conns = [dict(r) for r in con.execute(
            "SELECT id, provider, name, priority, isActive, data FROM providerConnections")]
    finally:
        con.close()

    wanted = {n["name"]: n["id"] for n in nodes if n["name"] in NODES}
    state = {name: {"id": node_id, "keys": set(), "priority": 0, "proxy": None}
             for name, node_id in wanted.items()}
    for row in conns:
        for name, node in state.items():
            if row["provider"] != node["id"]:
                continue
            try:
                data = json.loads(row["data"] or "{}")
            except ValueError:
                data = {}
            key = data.get("apiKey") or ""
            if key:
                node["keys"].add(key)
            node["priority"] = max(node["priority"], int(row["priority"] or 0))
            pool = (data.get("providerSpecificData") or {}).get("proxyPoolId")
            if pool and not node["proxy"]:
                node["proxy"] = pool
    return state


def counts():
    """{node name: number of keys it holds} - used for the tidy summary.

    Raises rather than returning {} when no configured node exists, so a stale
    name list cannot pass for "no keys".
    """
    state = _snapshot()
    if not state:
        raise Error(f"9router node(s) not found: {', '.join(NODES) or 'none configured'}")
    return {name: len(node["keys"]) for name, node in state.items()}


def add_key(sk, label, test_status="active"):
    """Add one key to the emptier node. Returns (status, node name).

    status is "added" or "exists". Connection names are `label + last 4` of the
    key, which stays unique even when an account mints keys across runs.
    Raises Error when 9router cannot be reached or the node is missing.
    """
    if not NODES:
        raise Error("no 9router node names configured (set TR_9ROUTER_NODES or "
                    f"write one per line in {NODES_FILE})")
    state = _snapshot()
    missing = [n for n in NODES if n not in state]
    if missing:
        raise Error(f"9router node(s) not found: {', '.join(missing)}")

    for name, node in state.items():
        if sk in node["keys"]:
            return "exists", name

    name = min(state, key=lambda n: (len(state[n]["keys"]), NODES.index(n)))
    node = state[name]
    payload = {
        "provider": node["id"],
        "apiKey": sk,
        "name": f"{label} {sk[-4:]}",
        "priority": node["priority"] + 1,
        "testStatus": test_status,
    }
    pool = os.environ.get("TR_9ROUTER_PROXY_POOL", "").strip()
    if pool:
        # Opt-in only. A pool moves the request off this machine's /24, which
        # is exactly the address the key was allowlisted to.
        payload["proxyPoolId"] = pool

    status, res = _api("POST", "/api/providers", payload)
    if status == 201:
        return "added", name
    if status == 409:
        # Two keys can share their last four characters; widen the suffix.
        payload["name"] = f"{label} {sk[-6:]}"
        status, res = _api("POST", "/api/providers", payload)
        if status == 201:
            return "added", name
        if status == 409:
            payload["name"] = f"{label} {sk[-8:]}"
            status, res = _api("POST", "/api/providers", payload)
            if status == 201:
                return "added", name
    raise Error(f"add {label} {sk[:10]}...{sk[-4:]}: {status} {res.get('error') or res}")
