#!/usr/bin/env python3
"""Paths, network helpers and the user agent that the CLI and its modules share.

One copy each, on purpose. A second `subnet()` is what let `rotate()` compare a
bare IP against a stored /24, and a second user agent is what had API calls
claiming one Chrome version while the browser driving the signup was another.
"""
import os
import re
import shutil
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


def _candidates():
    """Every browser worth trying, best first."""
    explicit = os.environ.get("CHROME_PATH") or os.environ.get("CHROME_BIN")
    if explicit:
        yield explicit
    base = os.path.join(HOME, ".cache/ms-playwright")
    if os.path.isdir(base):
        builds = sorted((d for d in os.listdir(base) if re.match(r"^chromium-\d+$", d)),
                        key=lambda d: int(d.split("-")[1]), reverse=True)
        for build in builds:
            for sub in ("chrome-linux64", "chrome-linux"):
                yield os.path.join(base, build, sub, "chrome")
    names = ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser",
             "brave", "brave-browser", "brave-origin", "vivaldi", "microsoft-edge")
    for name in names:
        found = shutil.which(name)
        if found:
            yield found
    # PATH is not always the caller's PATH (cron, a nix profile, systemd).
    for prefix in ("/run/current-system/sw/bin", os.path.join(HOME, ".nix-profile/bin"),
                   os.path.join("/etc/profiles/per-user", os.environ.get("USER", ""), "bin"),
                   "/usr/local/bin", "/usr/bin"):
        for name in names:
            yield os.path.join(prefix, name)


def _version_of(binary):
    """The binary's own version, or "" when it cannot start at all."""
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True,
                             timeout=15)
    except Exception:
        return ""
    found = re.search(r"(\d+\.\d+\.\d+\.\d+)", (out.stdout or "") + (out.stderr or ""))
    return found.group(1) if found else ""


_probed = False
_bin = None
_version = None


def chrome_bin():
    """The first candidate that actually starts.

    `--version` is the whole test: a Playwright build on a distro without its
    shared libs exists, is executable, and dies in the loader. Handing that to
    the launcher produced "SIGNUP_ERROR:" with nothing after it, so a binary
    that cannot run is skipped and the next one is tried.
    """
    global _probed, _bin, _version
    if not _probed:
        _probed = True
        for path in _candidates():
            if not (os.path.isfile(path) and os.access(path, os.X_OK)):
                continue
            version = _version_of(path)
            if version:
                _bin, _version = path, version
                break
    return _bin


def chrome_version():
    """Version of the browser that will be launched; "" when none can run."""
    if not _probed:
        chrome_bin()
    return _version or ""


def user_agent():
    """UA for the API calls, carrying the engine's real version.

    Chromium reports a reduced UA from v110 on ("156.0.0.0", not the full
    build), so the major is all that is needed to match what the tab sends.
    The literal is only reached by API-only runs (--add/--refresh) on a box
    with no runnable Chromium; every harvest has a binary to read.
    """
    major = (chrome_version() or "159").split(".")[0]
    return ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36")
