import asyncio
import json
import os
import platform
import random
import subprocess
import time
from typing import Optional
"""
MADE BY ISMOILOFF. GOOD LUCK HAVE FUN, THIS IS JUST PROJECT, USE IT ON UR OWN RISKS!

"""
import nodriver as uc

# Performance and resource-saving flags for Chrome
CHROME_ARGS = [
    "--disable-dev-shm-usage",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-breakpad",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--disable-translate",
    "--mute-audio",
    "--disk-cache-size=33554432",  # Cap disk cache to 32MB
    "--js-flags=--max-old-space-size=256",  # Cap V8 heap to 256MB
]


def _find_chrome() -> str:
    """Return the Chrome executable path, checking common locations per OS."""
    if os.environ.get("CHROME_PATH"):
        return os.environ["CHROME_PATH"]

    if platform.system() == "Windows":
        candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        ]
    else:
        candidates = [
            "/usr/bin/google-chrome-stable",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium-browser",
            "/usr/bin/chromium",
        ]

    for path in candidates:
        if os.path.isfile(path):
            return path

    raise FileNotFoundError(
        "Chrome not found in default locations. "
        "Set the CHROME_PATH environment variable to your Chrome executable."
    )


def _get_profile_dir() -> str:
    """Return a persistent Chrome profile directory for the current OS."""
    if os.environ.get("TS_PROFILE_DIR"):
        return os.environ["TS_PROFILE_DIR"]
    if platform.system() == "Windows":
        base = os.environ.get("TEMP") or os.environ.get("TMP") or r"C:\Temp"
        return os.path.join(base, "ts_profile")
    return "/tmp/ts_profile"


def _is_root() -> bool:
    """Check if running as root on Linux."""
    return platform.system() == "Linux" and hasattr(os, "geteuid") and os.geteuid() == 0


def _start_xvfb_if_needed(display: str = ":99") -> Optional[subprocess.Popen]:
    """On Linux headless servers, start a lightweight virtual display."""
    if platform.system() != "Linux":
        return None
    if os.environ.get("DISPLAY"):
        return None
    proc = subprocess.Popen(
        ["Xvfb", display, "-screen", "0", "1024x768x16"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.environ["DISPLAY"] = display
    time.sleep(0.5)
    return proc


async def start_browser(profile_dir: Optional[str] = None,
                        proxy: Optional[str] = None,
                        extra_args: Optional[list] = None) -> uc.Browser:
    """Launch an optimized Chrome browser with minimal resource consumption."""
    args = list(CHROME_ARGS)
    if proxy:
        # One route per identity: every request from this profile, including
        # Turnstile, leaves through the same address the account will use.
        args.append(f"--proxy-server={proxy}")
        # A proxied signup must not leak the host's real address over WebRTC.
        args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    if extra_args:
        # Per-account fingerprint flags (UA, locale, viewport) belong before
        # the first navigation: a page read after load cannot unsee them.
        args.extend(extra_args)
    return await uc.start(
        browser_executable_path=_find_chrome(),
        headless=False,
        user_data_dir=profile_dir or _get_profile_dir(),
        browser_args=args,
        sandbox=not _is_root(),
    )


async def solve_on_page(page: uc.Tab, sitekey: str, siteurl: str, timeout: int = 45,
                        action: Optional[str] = None,
                        cdata: Optional[str] = None) -> str:
    """Solve Cloudflare Turnstile on a given page/tab.

    action/cdata are passed through to turnstile.render; a server that checks
    the token's action (siteverify returns it) needs the widget rendered with
    the same action or the token is rejected.
    """
    await page.get(siteurl)
    action_js = f"action: {json.dumps(action)}," if action else ""
    cdata_js = f"cData: {json.dumps(cdata)}," if cdata else ""

    # 1. Let the SPA finish its first render: wiping the body while it is still
    # hydrating just gets overwritten by React and the widget never renders.
    for _ in range(40):
        try:
            if await page.evaluate("document.readyState") == "complete":
                break
        except Exception:
            pass
        await asyncio.sleep(0.5)
    await asyncio.sleep(2.0)

    JS = f"""        (() => {{
            if (window.__tsHooked) return 'already';
            window.__tsHooked = true;
            window._tsToken = null;
            window._tsError = null;

            // Do NOT patch attachShadow: forcing Cloudflare's widget roots open
            // breaks its own state machine (error 600010).

            const wrap = document.createElement('div');
            wrap.id = '_ts_box';
            wrap.style = 'position:fixed;top:20px;left:20px;z-index:2147483647;background:#fff;';
            document.documentElement.appendChild(wrap);

            window._tsLoad = function () {{
                turnstile.render('#_ts_box', {{
                    sitekey: '{sitekey}',
                    {action_js}{cdata_js}
                    callback: function(token) {{ window._tsToken = token; }},
                    'error-callback': function(code) {{ window._tsError = code; }}
                }});
            }};

            const s = document.createElement('script');
            s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?onload=_tsLoad&render=explicit';
            s.async = true;
            document.documentElement.appendChild(s);
        }})();
    """

    async def inject():
        try:
            await page.evaluate(JS)
        except Exception as exc:
            print(f"[solver] inject failed: {exc}")

    # 2. Clean HTML, halt background network activity, and intercept attachShadow
    await inject()

    async def get_state() -> dict:
        raw = await page.evaluate("""
            JSON.stringify((() => {
                if (window._tsError) return {error: window._tsError};
                if (window._tsToken) return {token: window._tsToken};
                const inp = document.querySelector('#_ts_box [name="cf-turnstile-response"]');
                if (inp && inp.value) return {token: inp.value};
                return {};
            })())
        """)
        return json.loads(raw) if raw and raw != 'null' else {}

    async def get_cf_iframe_rect() -> Optional[dict]:
        raw = await page.evaluate("""
            JSON.stringify((() => {
                let f = null;
                if (window._tsShadowRoot) {
                    f = window._tsShadowRoot.querySelector('iframe');
                }
                if (!f) {
                    for (const el of document.querySelectorAll('iframe')) {
                        const src = el.src || el.getAttribute('src') || '';
                        if (src.includes('challenges.cloudflare.com')) { f = el; break; }
                    }
                }
                if (f) {
                    const r = f.getBoundingClientRect();
                    if (r.width > 50 && r.height > 20) return {x: r.x, y: r.y, w: r.width, h: r.height};
                }
                return null;
            })())
        """)
        if raw and raw != 'null':
            return json.loads(raw)
        return None

    async def do_click(rect: Optional[dict]):
        if not rect:
            # Never click blind: on a live site that lands on the site's own UI.
            print("[solver] no Cloudflare iframe yet, waiting")
            return
        cx = rect["x"] + 28 + random.uniform(-3, 3)
        cy = rect["y"] + rect["h"] / 2 + random.uniform(-3, 3)
        print(f"[solver] clicking Cloudflare iframe at ({cx:.0f}, {cy:.0f})")
        await page.mouse_move(cx - 80, cy - 20)
        await asyncio.sleep(random.uniform(0.15, 0.25))
        await page.mouse_move(cx, cy)
        await asyncio.sleep(random.uniform(0.08, 0.15))
        await page.mouse_click(cx, cy)

    start_time = asyncio.get_event_loop().time()
    rect = None

    # Wait up to 5s for token or iframe to appear
    for _ in range(10):
        await asyncio.sleep(0.5)
        st = await get_state()
        if st.get("error"):
            error_code = str(st["error"])
        
            descriptions = {
                "110100": "Invalid sitekey",
                "110110": "Sitekey not found",
                "110200": "Domain not authorized for this sitekey",
                "110600": "Challenge timed out",
                "110620": "Interaction timed out",
                "200500": "Turnstile iframe failed to load",
            }
        
            description = descriptions.get(
                error_code,
                "Unknown Turnstile error"
            )
        
            raise RuntimeError(
                f"Cloudflare Turnstile error {error_code}: "
                f"{description}"
            )
        if st.get("token"):
            return st["token"]
        rect = await get_cf_iframe_rect()
        if rect:
            break

    deadline = start_time + timeout
    click_count = 0
    last_click = 0.0
    reinject = 0
    last_probe = asyncio.get_event_loop().time()

    while asyncio.get_event_loop().time() < deadline:
        st = await get_state()
        if st.get("error"):
            raise RuntimeError(f"Cloudflare Turnstile error {st['error']}")
        if st.get("token"):
            return st["token"]

        now = asyncio.get_event_loop().time()
        if now - last_probe > 5:
            last_probe = now
            alive = await page.evaluate("!!document.querySelector('#_ts_box')")
            if not alive and reinject < 3:
                reinject += 1
                print(f"[solver] widget node vanished, re-injecting ({reinject}/3)")
                await inject()
                await asyncio.sleep(1.5)
                rect = await get_cf_iframe_rect() or rect
                continue

        # Modern Turnstile passes on its own; clicking the managed widget early
        # actually puts it in a bad state (error 600010). Only nudge an
        # interactive checkbox if it has clearly stalled.
        if now - start_time > 20 and (click_count == 0 or now - last_click > 6):
            if click_count >= 4:
                await asyncio.sleep(0.3)
                continue
            rect = await get_cf_iframe_rect() or rect
            await do_click(rect)
            last_click = asyncio.get_event_loop().time()
            click_count += 1
            await asyncio.sleep(0.8)
            rect = await get_cf_iframe_rect() or rect
            continue

        await asyncio.sleep(0.3)

    st = await get_state()
    if st.get("token"):
        return st["token"]
    raise TimeoutError(f"Turnstile token not obtained within {timeout}s")


async def _solve(sitekey: str, siteurl: str, timeout: int) -> str:
    browser = await start_browser()
    try:
        page = await browser.get("about:blank")
        return await solve_on_page(page, sitekey, siteurl, timeout)
    finally:
        browser.stop()


def solve(sitekey: str, siteurl: str, timeout: int = 45) -> str:
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return asyncio.run(_solve(sitekey, siteurl, timeout))


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python solver.py <sitekey> <siteurl> [timeout]")
        sys.exit(1)

    timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 45
    xvfb = _start_xvfb_if_needed()
    try:
        token = solve(sys.argv[1], sys.argv[2], timeout=timeout)
        print(token)
    finally:
        if xvfb:
            xvfb.terminate()
