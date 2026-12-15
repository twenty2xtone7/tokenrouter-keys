#!/usr/bin/env python3
"""Egress rotator for TokenRouter signups.

One account, one network. Before a mailbox is minted the harvester calls
rotate(); this module tries the available ways to put the next signup on a
fresh address, then verifies the change against the public IP and records it.

Strategies, in default order:
  proxy   next entry in ~/.config/tokenrouter/proxies.txt (sets TR_PROXY)
  router  reboot the CPE through its own API (router.env: url/user/pass)
  adb     toggle mobile data on an attached phone (USB debugging on)
  command arbitrary hook: TR_ROTATE_CMD (airplane-mode applet, mmcli, ...)
  tor     NEWNYM on a local tor with a control port
  wifi    bounce the Wi-Fi link (only on request; same WAN on most CPEs)

usage:
  rotator.py                # rotate once, print the result
  rotator.py --status       # current egress, known /24s, capability probe
  rotator.py --chain adb,router --wait 40
  rotator.py --no-verify

env:
  TR_ROTATE_CHAIN   comma list (default above)
  TR_ROTATE_WAIT    seconds to wait for the new address (default 30)
  TR_ROTATE_CMD     shell command used by the `command` strategy
  TR_ROTATE_TOR     set 1 to allow the tor strategy to route signups
  TR_ROUTER_URL / TR_ROUTER_USER / TR_ROUTER_PASS   CPE credentials
  TR_PROXY          when set, no strategy runs; the given route is measured
"""
import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

from paths import ALLOW, CFG, IPV4, ROUTER_ENV, STATE, mask, proxy_pool, subnet

VERBOSE = False


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def detail(*a):
    if VERBOSE:
        print(*a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# measurement
# --------------------------------------------------------------------------

def _fetch(url, proxy=None, timeout=8):
    if proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy}))
    else:
        opener = urllib.request.build_opener()
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
    with opener.open(req, timeout=timeout) as r:
        return r.read().decode().strip()


def egress(proxy=None, rounds=2):
    """Public IPv4 for this route. Proxies are probed through themselves."""
    urls = ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com")
    for i in range(max(1, rounds)):
        try:
            ip = _fetch(urls[i % len(urls)], proxy=proxy)
        except Exception:
            continue
        if IPV4.match(ip):
            return ip
    return ""


# --------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------

def load_state():
    try:
        return json.load(open(STATE, encoding="utf-8"))
    except Exception:
        return {"last_ip": "", "history": [], "proxy_cursor": 0,
                "adopted": [], "failed": {}}


def save_state(state):
    os.makedirs(CFG, exist_ok=True)
    state["history"] = state.get("history", [])[-200:]
    with open(STATE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)


def extend_allow(ip):
    """New /24 goes into the never-expiring allowlist the same run."""
    cidr = subnet(ip)
    if not cidr:
        return []
    known = []
    try:
        with open(ALLOW, encoding="utf-8") as f:
            known = [line.split("#")[0].strip() for line in f if line.strip()]
    except OSError:
        pass
    if cidr in known:
        return []
    os.makedirs(CFG, exist_ok=True)
    with open(ALLOW, "a", encoding="utf-8") as f:
        f.write(cidr + "\n")
    detail(f"allowlist learned {cidr}")
    return [cidr]


# --------------------------------------------------------------------------
# strategies: each returns True when it believes the route moved
# --------------------------------------------------------------------------

def try_proxy(state):
    pool = proxy_pool()
    if not pool:
        return False, None
    cursor = int(state.get("proxy_cursor", 0) or 0)
    for step in range(len(pool)):
        proxy = pool[(cursor + step) % len(pool)]
        ip = egress(proxy, rounds=1)
        if not ip:
            detail(f"proxy {mask(proxy)} unreachable")
            continue
        state["proxy_cursor"] = (cursor + step + 1) % len(pool)
        os.environ["TR_PROXY"] = proxy
        os.environ["TR_ROTATE_OWNED"] = "1"
        os.environ["TR_ROTATE_PROXY_IP"] = ip
        detail(f"proxy {mask(proxy)} egress {ip}")
        return True, ip
    return False, None


def zte_login(gw, user, password, timeout=8):
    """ZTE GoAhead CPEs: LOGIN returns {"result":"0"} on success."""
    body = urllib.parse.urlencode({
        "isTest": "false",
        "goformId": "LOGIN",
        "password": base64.b64encode(password.encode()).decode(),
        "user": user,
    }).encode()
    req = urllib.request.Request(
        f"{gw.rstrip('/')}/goform/goform_set_cmd_process", data=body,
        headers={"Referer": gw + "/", "Content-Type":
                 "application/x-www-form-urlencoded; charset=UTF-8"},
        method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode() or "{}")


def zte_reboot(gw, timeout=8):
    body = urllib.parse.urlencode({"isTest": "false", "goformId": "REBOOT_DEVICE"}).encode()
    req = urllib.request.Request(
        f"{gw.rstrip('/')}/goform/goform_set_cmd_process", data=body,
        headers={"Referer": gw + "/", "Content-Type":
                 "application/x-www-form-urlencoded; charset=UTF-8"},
        method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode() or "{}")


def router_conf():
    cfg = {}
    if os.path.exists(ROUTER_ENV):
        for raw in open(ROUTER_ENV, encoding="utf-8"):
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip("'\"")
    for key in ("url", "user", "pass"):
        env = os.environ.get("TR_ROUTER_" + key.upper())
        if env:
            cfg[key] = env
    return cfg


def try_router(config):
    """Reboot the CPE; the mobile WAN comes back with a new address."""
    conf = config or router_conf()
    if not conf.get("url") or not conf.get("pass"):
        detail("router: no router.env (url/user/pass), skipped")
        return False
    gw = conf["url"]
    user = conf.get("user") or "admin"
    try:
        res = zte_login(gw, user, conf["pass"])
        if str(res.get("result")) != "0":
            detail(f"router: login refused ({res})")
            return False
        detail("router: logged in, rebooting")
        zte_reboot(gw)
    except Exception as exc:
        detail(f"router: {type(exc).__name__}: {exc}")
        return False
    # A rebooting CPE stops answering; wait for it to come back before the
    # egress poller is allowed to give up on the old address.
    deadline = time.time() + 150
    while time.time() < deadline:
        try:
            urllib.request.urlopen(gw, timeout=3)
            break
        except Exception:
            time.sleep(4)
    return True


def adb_serial():
    if not shutil.which("adb"):
        return None
    try:
        out = subprocess.run(["adb", "devices"], capture_output=True, text=True,
                             timeout=10).stdout
    except Exception:
        return None
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            return parts[0]
    return None


def adb_sh(serial, cmd):
    try:
        r = subprocess.run(["adb", "-s", serial, "shell", cmd], capture_output=True,
                           text=True, timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def try_adb(serial):
    """Toggle mobile data (or airplane mode) on the tethered phone."""
    if not serial:
        return False
    toggled = adb_sh(serial, "svc data disable") and adb_sh(serial, "svc data enable")
    if not toggled:
        adb_sh(serial, "cmd connectivity airplane-mode enable")
        time.sleep(3)
        toggled = adb_sh(serial, "cmd connectivity airplane-mode disable")
    if toggled:
        detail("adb: mobile data bounced")
    return toggled


def _airplane_state(serial):
    """Reserved for future strategies that need the current mode before toggling."""
    try:
        r = subprocess.run(["adb", "-s", serial, "shell", "settings get global airplane_mode_on"],
                           capture_output=True, text=True, timeout=10)
        return "enabled" if r.stdout.strip() == "1" else "disabled"
    except Exception:
        return "disabled"


def try_command(cmd):
    if not cmd:
        return False
    detail(f"command: {cmd}")
    try:
        return subprocess.call(cmd, shell=True, timeout=120) == 0
    except Exception:
        return False


def tor_port():
    for port in (9051, 9151):
        if _socket_open(port):
            return port
    return None


def _socket_open(port):
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


def tor_newnym(port):
    import socket
    for auth in ("", "cookie"):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                if auth == "cookie":
                    path = "/run/tor/control.authcookie"
                    if not os.path.exists(path):
                        continue
                    cookie = open(path, "rb").read().hex()
                    s.sendall(f'AUTHENTICATE {cookie}\r\n'.encode())
                else:
                    s.sendall(b'AUTHENTICATE\r\n')
                resp = s.recv(256)
                if b"250" not in resp:
                    continue
                s.sendall(b"SIGNAL NEWNYM\r\n")
                return b"250" in s.recv(256)
        except Exception:
            continue
    return False


def try_tor():
    port = tor_port()
    if not port:
        detail("tor: no control port")
        return False
    if not tor_newnym(port):
        return False
    proxy = "socks5h://127.0.0.1:9050"
    ip = egress(proxy, rounds=1)
    if not ip:
        return False
    os.environ["TR_PROXY"] = proxy
    os.environ["TR_ROTATE_OWNED"] = "1"
    os.environ["TR_ROTATE_PROXY_IP"] = ip
    detail(f"tor: new circuit egress {ip}")
    return True


def try_wifi(iface):
    if not shutil.which("nmcli"):
        return False
    try:
        subprocess.call(["nmcli", "device", "disconnect", iface], timeout=30,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)
        rc = subprocess.call(["nmcli", "device", "connect", iface], timeout=45,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return rc == 0
    except Exception:
        return False


# --------------------------------------------------------------------------
# chain
# --------------------------------------------------------------------------

# The environment a strategy is allowed to hand to the rest of the run.
ROUTE_ENV = ("TR_PROXY", "TR_ROTATE_OWNED", "TR_ROTATE_PROXY_IP")


def _restore_env(saved):
    """Put the route back the way a strategy found it."""
    for key, value in saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def chain_names():
    raw = os.environ.get("TR_ROTATE_CHAIN", "").strip()
    if raw:
        return [n.strip() for n in raw.split(",") if n.strip()]
    # `wifi` is deliberately absent: reconnecting a station to the same AP
    # keeps the AP's WAN address. Use it only via --chain when it helps.
    return ["proxy", "router", "adb", "command", "tor"]


def rotate(chain=None, wait=None, verify=True):
    """Run strategies until the egress address actually changes."""
    state = load_state()
    before_proxy = os.environ.get("TR_PROXY", "")
    before_ip = egress(before_proxy or None)
    wait = wait if wait is not None else float(os.environ.get("TR_ROTATE_WAIT", "30") or 30)
    result = {"ok": False, "before": before_ip, "after": before_ip,
              "strategy": None, "proxy": before_proxy, "changed": False}

    if before_proxy:
        # An explicit route wins: measure it, never silently swap it. Compare
        # /24 against /24 -- `last_ip` is stored as one, so a bare IP on the
        # left made this say "changed" on every single run.
        result.update(ok=True, after=before_ip, strategy="env", proxy=before_proxy,
                      changed=bool(before_ip)
                      and subnet(before_ip) != state.get("last_ip", ""))
        detail(f"TR_PROXY is set; egress {before_ip}")
        return result

    serial = adb_serial()
    iface = os.environ.get("TR_WIFI_IFACE") or "wlp1s0"
    for name in (chain or chain_names()):
        attempted, hint_ip = False, ""
        # A strategy that fails to move the address must not leave its route
        # behind: the next strategy would then be measured through the proxy
        # the previous one abandoned.
        saved_env = {k: os.environ.get(k) for k in ROUTE_ENV}
        try:
            if name == "proxy":
                attempted, hint_ip = try_proxy(state)
            elif name == "router":
                attempted = try_router(router_conf())
            elif name == "adb":
                attempted = try_adb(serial)
            elif name == "command":
                attempted = try_command(os.environ.get("TR_ROTATE_CMD", ""))
            elif name == "tor":
                attempted = try_tor()
            elif name == "wifi":
                attempted = try_wifi(iface)
            else:
                detail(f"unknown strategy {name}")
        except Exception as exc:
            detail(f"{name}: {type(exc).__name__}: {exc}")
        if not attempted:
            _restore_env(saved_env)
            state.setdefault("failed", {})[name] = int(time.time())
            continue

        proxy = os.environ.get("TR_PROXY") or None
        deadline = time.time() + wait
        now_ip = hint_ip
        while True:
            now_ip = now_ip or egress(proxy, rounds=1)
            if not verify or (now_ip and now_ip != before_ip):
                break
            if time.time() >= deadline:
                break
            now_ip = ""
            time.sleep(3)

        result.update(strategy=name, after=now_ip, proxy=proxy,
                      changed=bool(now_ip and now_ip != before_ip))
        if now_ip:
            state["last_ip"] = subnet(now_ip)
            state["history"].append({"ip": now_ip, "strategy": name,
                                     "at": int(time.time())})
            save_state(state)
            if result["changed"]:
                extend_allow(now_ip)
                os.environ["TR_ROTATE_IP"] = now_ip
                result["ok"] = True
                return result
        _restore_env(saved_env)
        detail(f"{name}: no address change after {wait:.0f}s, next strategy")

    save_state(state)
    return result


def status():
    state = load_state()
    ip = egress(None)
    print(f"egress      {ip or '?'}  ({subnet(ip) or 'unknown'})")
    print(f"previous    {state.get('last_ip') or '-'}")
    print(f"proxy pool  {len(proxy_pool())} route(s)")
    print(f"router      {'configured' if router_conf().get('pass') else 'no router.env'}")
    print(f"adb         {adb_serial() or 'no device'}")
    print(f"command     {os.environ.get('TR_ROTATE_CMD') or '-'}")
    print(f"tor         {'port ' + str(tor_port()) if tor_port() else 'not running'}")
    known = []
    try:
        known = [l.split("#")[0].strip() for l in open(ALLOW, encoding="utf-8") if l.strip()]
    except OSError:
        pass
    print(f"allowlist   {', '.join(known) or '-'}")


def main():
    global VERBOSE
    ap = argparse.ArgumentParser(description="Rotate the signup egress.")
    ap.add_argument("--status", action="store_true", help="show egress and available strategies")
    ap.add_argument("--chain", help="comma-separated strategy order")
    ap.add_argument("--wait", type=float, help="seconds to wait for the address change")
    ap.add_argument("--no-verify", action="store_true", help="accept the strategy's own report")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    VERBOSE = args.verbose
    if args.status:
        status()
        return 0
    chain = [c.strip() for c in args.chain.split(",")] if args.chain else None
    res = rotate(chain=chain, wait=args.wait, verify=not args.no_verify)
    print(json.dumps(res))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
