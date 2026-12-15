#!/usr/bin/env python3
"""Paths, network helpers and the user agent that the CLI and its modules share.

One copy each, on purpose. A second `subnet()` is what let `rotate()` compare a
bare IP against a stored /24, and a second user agent is what had API calls
claiming one Chrome version while the browser driving the signup was another.
"""
import os
import re
import subprocess

HOME = os.path.expanduser("~")
CFG = os.path.join(HOME, ".config/tokenrouter")
ALLOW = os.path.join(CFG, "allow.txt")
PROXIES = os.path.join(CFG, "proxies.txt")
ROUTER_ENV = os.path.join(CFG, "router.env")
STATE = os.path.join(CFG, "rotate.json")
NODES_FILE = os.path.join(CFG, "nodes.txt")

IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
CIDR = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$")


def subnet(ip):
    """The /24 an address belongs to. Both sides of a comparison use this."""
    return ".".join(ip.split(".")[:3]) + ".0/24" if ip else ""


def valid_cidr(value):
    """True for a dotted quad /prefix narrow enough for a key allowlist."""
    m = CIDR.match((value or "").strip())
    if not m:
        return False
    if any(int(octet) > 255 for octet in m.group(1).split(".")):
        return False
    return 8 <= int(m.group(2)) <= 32


def mask(url):
    """Proxy URL with its credentials hidden, for logs."""
    return re.sub(r"//[^@/]+@", "//***@", url)


def proxy_pool():
    """One route per line in proxies.txt; blanks and `#` comments ignored."""
    try:
        with open(PROXIES, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    return [line.strip() for line in lines
            if line.strip() and not line.strip().startswith("#")]


def chrome_bin():
    """The Chrome the signup drives; also the engine the API calls claim."""
    explicit = os.environ.get("CHROME_PATH") or os.environ.get("CHROME_BIN")
    if explicit and os.path.exists(explicit):
        return explicit
    base = os.path.join(HOME, ".cache/ms-playwright")
    if os.path.isdir(base):
        builds = sorted((d for d in os.listdir(base) if re.match(r"^chromium-\d+$", d)),
                        key=lambda d: int(d.split("-")[1]), reverse=True)
        for build in builds:
            for sub in ("chrome-linux64", "chrome-linux"):
                path = os.path.join(base, build, sub, "chrome")
                if os.path.exists(path):
                    return path
    for path in ("/usr/bin/google-chrome-stable", "/usr/bin/google-chrome",
                 "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        if os.path.exists(path):
            return path
    return None


_version = None


def chrome_version():
    """The binary's own version, e.g. "141.0.7390.54"; "" when unknown."""
    global _version
    if _version is None:
        _version = ""
        binary = chrome_bin()
        if binary:
            try:
                out = subprocess.run([binary, "--version"], capture_output=True,
                                     text=True, timeout=15).stdout
                found = re.search(r"(\d+\.\d+\.\d+\.\d+)", out)
                _version = found.group(1) if found else ""
            except Exception:
                pass
    return _version


def user_agent():
    """UA for the API calls, carrying the engine's real version.

    The literal is only reached by API-only runs (--add/--refresh) on a box
    with no Chrome installed; every harvest has a binary to read.
    """
    version = chrome_version() or "159.0.0.0"
    return ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{version} Safari/537.36")
