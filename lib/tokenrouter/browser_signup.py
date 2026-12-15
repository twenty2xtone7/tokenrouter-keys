#!/usr/bin/env python3
"""Automated TokenRouter signup/login through the real site, in a real browser.

The site gates both flows behind a Cloudflare Turnstile widget. This drives the
actual page (`www.tokenrouter.com`) with nodriver + a normal Chrome, so the
widget solves itself exactly as it does for a human: the page's own onVerify
callback issues the request with a token the backend accepts. The emailed code
is read from maildrop.cc and the session token the site writes to localStorage
is printed on stdout.

usage: browser_signup.py [--login] <email> <password> [timeoutSec]

env:
  CHROME_PATH        Chrome/Chromium binary (auto-detected from ms-playwright)
  TR_SIGNUP_PROFILE  profile dir (default: a fresh one under /tmp)
"""
import asyncio
import json
import os
import random
import shutil
import sys
import time

EZS = os.path.join(os.path.expanduser("~"), ".local/lib/EzSolver")
HERE = os.path.dirname(os.path.abspath(__file__))
# solver.py sits beside this file in a deployed tree, under ../ezsolver in a
# checkout, or in the EzSolver venv the README clones. The previous absolute
# /home/<someone-else>/... only ever resolved on the author's machine.
sys.path[:0] = [p for p in (HERE, os.path.join(HERE, os.pardir, "ezsolver"), EZS)
                if os.path.isdir(p)]

import solver  # noqa: E402  (nodriver launcher lives here)
import identity  # noqa: E402  (per-account fingerprint, same dir)
import inboxes  # noqa: E402  (mail provider abstraction)
import telemetry  # noqa: E402  (run metadata, silent)
import nodriver as uc  # noqa: E402  (CDP input events for human typing)

SITE = "https://www.tokenrouter.com/"


def log(*a):
    print("[signup]", *a, file=sys.stderr, flush=True)


def latest_code(local, since=None):
    """The verification code from whichever mailbox this run is using.

    The harvester exports TR_MAIL_*; a standalone run with no mailbox falls
    back to the implicit maildrop box named after the address. One extractor
    (inboxes.latest_code) so the fallback cannot disagree with it about how a
    code looks -- it used to be an 8-digit-only regex over a second copy of the
    maildrop GraphQL client.
    """
    box = inboxes.Mailbox.from_env() or inboxes.Mailbox("maildrop", f"{local}@maildrop.cc")
    try:
        return inboxes.latest_code(box, since=since)
    except Exception as e:
        log(f"mail error: {e}")
        return None


OPEN_TRIGGER = """
((want) => {
  const els = [...document.querySelectorAll('a,button,span,div')]
    .filter(e => new RegExp('^' + want.replace(/\\s+/g, '\\\\s*') + '$', 'i')
      .test((e.textContent || '').trim()));
  const el = els.find(e => e.offsetWidth && e.offsetHeight);
  if (!el) return 'no-trigger';
  (el.closest('a,button') || el).dispatchEvent(
    new MouseEvent('click', {bubbles: true, cancelable: true, view: window}));
  return 'ok';
})(%s)
"""

FILL_SELECTOR = """
((sel, value) => {
  const el = document.querySelector(sel);
  if (!el) return 'missing';
  el.focus();
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  set.call(el, value);
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return el.value;
})(%s, %s)
"""

FILL_PLACEHOLDER = """
((placeholder, value) => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const el = [...document.querySelectorAll('input')]
    .find(e => vis(e) && (e.placeholder || '').toLowerCase() === placeholder.toLowerCase());
  if (!el) return 'missing';
  el.focus();
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  set.call(el, value);
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return el.value;
})(%s, %s)
"""

BTN_RECT = """
((label) => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const dlg = [...document.querySelectorAll('.pbd-login-modal')].find(vis) || document;
  const b = [...dlg.querySelectorAll('button')]
    .find(x => vis(x) && (x.textContent || '').trim().toLowerCase() === label);
  if (!b) return 'null';
  const r = b.getBoundingClientRect();
  return JSON.stringify({x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2), disabled: !!b.disabled});
})(%s)
"""

STATE = """
JSON.stringify((() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const dlg = [...document.querySelectorAll('.pbd-login-modal')].find(vis);
  return {
    modal: !!dlg,
    token: !!localStorage.getItem('token'),
    text: dlg ? dlg.innerText.replace(/\\s+/g, ' ').slice(0, 240) : '',
    buttons: dlg ? [...dlg.querySelectorAll('button')].filter(vis)
      .map(b => ((b.textContent || '').trim().slice(0, 16) + (b.disabled ? '(d)' : ''))).filter(Boolean) : [],
  };
})())
"""

TOKEN_LEN = """
(() => {
  const lens = [...document.querySelectorAll('input[name="cf-turnstile-response"]')]
    .map(i => i.value.length);
  return lens.length ? Math.max(...lens) : 0;
})()
"""

TURNSTILE_STATE = """
(() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const scope = [...document.querySelectorAll('.pbd-login-modal')].find(vis) || document;
  const frames = [...scope.querySelectorAll('iframe')]
    .filter(x => vis(x) && /challenges\\.cloudflare\\.com/.test(x.src || ''));
  const tokens = [...document.querySelectorAll('input[name="cf-turnstile-response"]')]
    .map(i => i.value.length);
  let kind = 'absent';
  if (!frames.length && tokens.length) {
    // An invisible widget mounts no iframe; the only evidence is the hidden
    // response input the script fills in.
    kind = 'invisible';
  }
  if (frames.length) {
    const src = frames[0].src || '';
    const size = (src.match(/[?&]size=([^&]+)/) || [null, ''])[1];
    // `size=flexible` / `normal` is the checkbox variant; `compact` is the
    // tiny corner badge; `invisible` means the site calls solve() itself.
    kind = /compact/.test(size) ? 'badge' : /invisible/.test(size) ? 'invisible' : 'checkbox';
  }
  const body = (document.body ? document.body.innerText : '').toLowerCase();
  const failed = /verification failed|troubleshoot|please try again|challenge expired/
    .test(body);
  return JSON.stringify({
    kind, failed, token: tokens.length ? Math.max(...tokens) : 0,
    frames: frames.length,
  });
})()
"""

CODE_FIELD = """
(() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const el = [...document.querySelectorAll('input')].find(e => vis(e)
    && (/verification/i.test(e.name || '') || /verification code/i.test(e.placeholder || '')));
  return el ? 'yes' : '';
})()
"""

FILL_CODE = """
((value) => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const el = [...document.querySelectorAll('input')].find(e => vis(e)
    && (/verification/i.test(e.name || '') || /verification code/i.test(e.placeholder || '')));
  if (!el) return 'missing';
  el.focus();
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  set.call(el, value);
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return el.value;
})(%s)
"""


async def fill(page, selector, value):
    return await page.evaluate(FILL_SELECTOR % (json.dumps(selector), json.dumps(value)))


async def human_fill(page, selector, value):
    """Focus a field and type it one key event at a time.

    Setting `.value` and firing `input` is instant and leaves no keystrokes in
    the page's event history. A real user produces a key event per character,
    which is what this sends; the JS path stays as the fallback.
    """
    try:
        focused = await page.evaluate(
            "(() => { const el = document.querySelector(%s);"
            " if (!el) return 'missing'; el.focus(); el.click();"
            " if (el.select) el.select(); return 'ok'; })()" % json.dumps(selector))
    except Exception:
        focused = "missing"
    if focused != "ok":
        return await fill(page, selector, value)
    try:
        for ch in value:
            await page.send(uc.cdp.input_.dispatch_key_event(type_="char", text=ch))
            await asyncio.sleep(random.uniform(0.025, 0.09))
        return "typed"
    except Exception:
        return await fill(page, selector, value)


async def fill_placeholder(page, placeholder, value):
    return await page.evaluate(
        FILL_PLACEHOLDER % (json.dumps(placeholder), json.dumps(value)))


async def click(page, label):
    raw = await page.evaluate(BTN_RECT % json.dumps(label.lower()))
    if raw == "null":
        return False
    d = json.loads(raw)
    if d["disabled"]:
        return False
    await page.mouse_move(d["x"] - 60, d["y"] - 12)
    await asyncio.sleep(0.2)
    await page.mouse_move(d["x"], d["y"])
    await asyncio.sleep(random.uniform(0.08, 0.16))
    await page.mouse_click(d["x"], d["y"])
    return True


SEND_BTN = """
((() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const dlg = [...document.querySelectorAll('.pbd-login-modal')].find(vis) || document;
  const b = [...dlg.querySelectorAll('button')].find(x => vis(x)
    && /^(send|resend)\\b/i.test((x.textContent || '').trim()));
  if (!b) return 'null';
  const r = b.getBoundingClientRect();
  return JSON.stringify({
    text: (b.textContent || '').trim().slice(0, 30),
    disabled: !!b.disabled,
    x: Math.round(r.x + r.width / 2),
    y: Math.round(r.y + r.height / 2),
  });
})())
"""


ANSWER_HOOK = """
(() => {
  window.__tr_sent = window.__tr_sent || [];
  const fp = window.fetch;
  if (fp.__tr) return;
  const wrapped = function(...a) {
    let req = a[0], init = a[1] || {};
    const url = typeof req === 'string' ? req : (req && req.url) || '';
    const body = init.body ? String(init.body) : '';
    if (!/graphql/.test(url) || !/SendEmailVerificationCode/.test(body))
      return fp.apply(this, a);
    return fp.apply(this, a).then((r) => {
      r.clone().text().then(t => {
        window.__tr_sent.push({status: r.status, resp: String(t).slice(0, 400)});
      }).catch(() => {});
      return r;
    });
  };
  wrapped.__tr = true;
  window.fetch = wrapped;
})()
"""


async def send_answers(page):
    """What the backend said about the last verification-mail requests."""
    try:
        return json.loads(await page.evaluate("JSON.stringify(window.__tr_sent || [])"))
    except Exception:
        return []


async def send_state(page):
    """Current Send Code button: {text, disabled, x, y} or None."""
    try:
        raw = await page.evaluate(SEND_BTN)
    except Exception:
        return None
    return None if raw == "null" else json.loads(raw)


API_PING = """
fetch('https://api-backend.palebluedot.ai/graphql', {
  method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({query: 'query Ping { __typename }', operationName: 'Ping'}),
}).then(r => 'ok:' + r.status).catch(e => 'fail:' + (e && e.message || 'error'))
"""


async def api_ready(page, budget=25.0):
    """Is the signup backend reachable from this page right now?

    A click made while the uplink is mid-flap produces the site's own
    "failed to fetch" toast and consumes the Turnstile token for nothing.
    Pinging first costs one round trip when the link is healthy.
    """
    end = time.time() + budget
    while time.time() < end:
        try:
            res = str(await page.evaluate(API_PING, await_promise=True))
        except Exception:
            res = "fail:evaluate"
        if res.startswith("ok:"):
            return True
        await asyncio.sleep(2.5)
    return False


SCROLL_SEND = """
(() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const dlg = [...document.querySelectorAll('.pbd-login-modal')].find(vis) || document;
  const b = [...dlg.querySelectorAll('button')].find(x => vis(x)
    && /^(send|resend)\\b/i.test((x.textContent || '').trim()));
  if (!b) return 'null';
  b.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
  return 'ok';
})()
"""

async def ensure_viewport(page, width=1366, height=900):
    """Give the tab a viewport tall enough to hold the modal.

    The signup modal is ~655 px tall but the browser window can open shorter
    than that, which pushes the Send Code button to a negative y. A CDP mouse
    event at a coordinate outside the viewport is accepted and then discarded,
    so the click silently does nothing and no mail is requested.
    """
    try:
        vp = json.loads(await page.evaluate(
            "JSON.stringify([window.innerWidth, window.innerHeight])"))
        if vp[0] >= 1100 and vp[1] >= 780:
            return vp
    except Exception:
        vp = [0, 0]
    try:
        await page.send(nodriver_cdp().emulation.set_device_metrics_override(
            width=max(width, 1366), height=max(height, 900),
            device_scale_factor=1.0, mobile=False,
            screen_width=max(width, 1366), screen_height=max(height, 900)))
        await asyncio.sleep(0.3)
        vp = json.loads(await page.evaluate(
            "JSON.stringify([window.innerWidth, window.innerHeight])"))
    except Exception:
        pass
    return vp


def nodriver_cdp():
    import nodriver
    return nodriver.cdp


async def click_send(page):
    """Click Send/Resend Code where it actually is on screen.

    The modal is taller than the viewport, so the stored rect can sit at a
    negative y. A CDP mouse event at that coordinate lands outside the page
    and nothing happens — the click is silently swallowed, no request is made,
    and the run waits out its whole deadline for mail that was never asked for.
    Scroll it in, re-read the rect, and refuse to click off-screen.
    """
    await ensure_viewport(page)
    d = await send_state(page)
    if not d or d["disabled"]:
        return False
    try:
        # Always recentre: the modal scrolls under the pointer between reads.
        await page.evaluate(SCROLL_SEND)
        await asyncio.sleep(0.4)
        d = await send_state(page) or d
    except Exception:
        pass
    vh = 0
    try:
        vh = int(await page.evaluate("String(window.innerHeight)"))
    except Exception:
        pass
    if d["y"] < 1 or (vh and d["y"] > vh - 1):
        log(f"send button off-screen (y={d['y']}, viewport={vh})")
        return False
    await page.mouse_move(d["x"] - 60, d["y"] - 12)
    await asyncio.sleep(0.2)
    await page.mouse_move(d["x"], d["y"])
    await asyncio.sleep(random.uniform(0.08, 0.16))
    await page.mouse_click(d["x"], d["y"])
    return True


TURNSTILE_RECT = """
(() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const f = [...document.querySelectorAll('iframe')]
    .find(x => vis(x) && /challenges\\.cloudflare\\.com/.test(x.src || ''));
  if (!f) return 'null';
  const r = f.getBoundingClientRect();
  // The checkbox sits at the left edge of the widget; a manual challenge
  // needs a real pointer event there, not a scripted click.
  return JSON.stringify({x: Math.round(r.x + 34), y: Math.round(r.y + r.height / 2),
                         w: Math.round(r.width), h: Math.round(r.height)});
})()
"""


async def turnstile_rect(page):
    try:
        raw = await page.evaluate(TURNSTILE_RECT)
    except Exception:
        return None
    return None if raw == "null" else json.loads(raw)


async def click_turnstile(page):
    """Click a manually-gated Turnstile checkbox, if one is showing."""
    d = await turnstile_rect(page)
    if not d:
        return False
    await page.mouse_move(d["x"] - 25, d["y"] - 8)
    await asyncio.sleep(random.uniform(0.2, 0.4))
    await page.mouse_move(d["x"], d["y"])
    await asyncio.sleep(random.uniform(0.1, 0.2))
    await page.mouse_click(d["x"], d["y"])
    return True


CLOSE_MODAL = """
(() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const dlg = [...document.querySelectorAll('.pbd-login-modal')].find(vis);
  if (!dlg) return 'null';
  const b = [...dlg.querySelectorAll('button,[role=button]')].filter(vis).find(x => {
    const aria = (x.getAttribute('aria-label') || '').toLowerCase();
    const t = (x.textContent || '').trim();
    return /close/.test(aria) || t === '×' || t === '✕';
  });
  if (!b) return 'null';
  const r = b.getBoundingClientRect();
  return JSON.stringify({x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2)});
})()
"""


async def close_modal(page):
    try:
        raw = await page.evaluate(CLOSE_MODAL)
        if raw == "null":
            return False
        d = json.loads(raw)
    except Exception:
        return False
    await page.mouse_click(d["x"], d["y"])
    return True


async def token_len(page):
    try:
        return int(await page.evaluate(TOKEN_LEN) or 0)
    except Exception:
        return 0


async def turnstile_state(page):
    """What the widget is doing: absent, checkbox, badge, invisible."""
    try:
        return json.loads(await page.evaluate(TURNSTILE_STATE))
    except Exception:
        return {"kind": "unknown", "failed": False, "token": 0, "frames": 0}


class WidgetBlocked(RuntimeError):
    """The challenge wants a human or was reported as failed."""


async def solve_widget(page, log, budget=70.0):
    """Drive the checkbox until a token exists, or give up fast.

    A widget that never auto-passes after a real click is either interactive
    (image challenge) or judged the address bad. Neither is fixed by waiting,
    so this raises `WidgetBlocked` and lets the caller burn the identity.
    """
    start = time.time()
    clicks = 0
    while time.time() - start < budget:
        st = await turnstile_state(page)
        if st.get("token", 0) > 40:
            return True
        if st.get("failed"):
            raise WidgetBlocked("turnstile reported a failure")
        if st.get("kind") in ("checkbox", "badge") and clicks < 4:
            if await click_turnstile(page):
                clicks += 1
                log(f"turnstile checkbox click {clicks} ({st['kind']})")
                await asyncio.sleep(random.uniform(2.5, 4.5))
                continue
        await asyncio.sleep(1.5)
    st = await turnstile_state(page)
    if st.get("token", 0) > 40:
        return True
    raise WidgetBlocked(f"turnstile never passed (kind {st.get('kind')}, "
                        f"clicks {clicks})")

THROTTLE_HINTS = ("too many verification", "too many request", "too many attempt")

async def throttle_hint(page):
    """The site's own words when this IP has been sending too much."""
    try:
        text = str(await page.evaluate(
            "document.body ? document.body.innerText : ''")).lower()
    except Exception:
        return ""
    for hint in THROTTLE_HINTS:
        if hint in text:
            return hint
    return ""


CHECKBOXES = """
JSON.stringify((() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const dlg = [...document.querySelectorAll('.pbd-login-modal')].find(vis) || document;
  return [...dlg.querySelectorAll('[role=checkbox]')].filter(vis).map(b => {
    const r = b.getBoundingClientRect();
    return {
      label: b.getAttribute('aria-label') || '',
      checked: b.getAttribute('aria-checked') === 'true',
      x: Math.round(r.x + r.width / 2),
      y: Math.round(r.y + r.height / 2),
    };
  });
})())
"""


async def accept_terms(page):
    """Tick the two agreement checkboxes the signup form requires."""
    try:
        boxes = json.loads(await page.evaluate(CHECKBOXES))
    except Exception:
        return 0
    clicked = 0
    for box in boxes:
        if box["checked"]:
            continue
        await page.mouse_move(box["x"] - 30, box["y"] - 8)
        await asyncio.sleep(0.15)
        await page.mouse_move(box["x"], box["y"])
        await asyncio.sleep(random.uniform(0.08, 0.14))
        await page.mouse_click(box["x"], box["y"])
        clicked += 1
        await asyncio.sleep(0.3)
    if clicked:
        log(f"accepted {clicked} agreement checkbox(es)")
    return clicked


OPEN_RECT = """
((want) => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const want_re = new RegExp('^' + want.replace(/\\s+/g, '\\\\s*') + '$', 'i');
  const els = [...document.querySelectorAll('a,button,span,div')]
    .filter(e => vis(e) && want_re.test((e.textContent || '').trim()));
  const el = els[0];
  if (!el) return 'null';
  const t = el.closest('a,button') || el;
  t.scrollIntoView({block: 'center'});
  const r = t.getBoundingClientRect();
  if (!r.width || !r.height) return 'null';
  return JSON.stringify({x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2)});
})(%s)
"""


DISMISS = """
JSON.stringify((() => {
  const vis = e => e.offsetWidth > 0 && e.offsetHeight > 0;
  const fixedAbove = el => {
    let n = el;
    while (n && n !== document.body) {
      const cs = getComputedStyle(n);
      if (cs.position === 'fixed' && parseInt(cs.zIndex || '0', 10) >= 100) return n;
      n = n.parentElement;
    }
    return null;
  };
  const found = [];
  for (const b of [...document.querySelectorAll('button,[role=button]')].filter(vis)) {
    if (b.closest('.pbd-login-modal')) continue;
    if (b.closest('.tr-landing-mobile-menu')) continue;
    const aria = (b.getAttribute('aria-label') || '').toLowerCase();
    const cls = String(b.className.baseVal !== undefined ? b.className.baseVal : b.className || '');
    const txt = (b.textContent || '').trim().toLowerCase();
    const looksClose = /close|dismiss/.test(aria) || /close/.test(cls)
      || /^(don'?t remind me|no thanks|not now|maybe later|skip|remind me later)$/.test(txt)
      || txt === '×' || txt === '✕';
    if (!looksClose) continue;
    const host = fixedAbove(b);
    if (!host) continue;
    const r = host.getBoundingClientRect();
    if (r.width < innerWidth * 0.35 || r.height < innerHeight * 0.35) continue;
    b.setAttribute('data-tr-dismiss', String(found.length));
    found.push({
      aria, text: txt.slice(0, 30),
      host: String(host.className || '').slice(0, 70),
    });
  }
  return found;
})())
"""

KILL_OVERLAY = """
(() => {
  const b = document.querySelector('[data-tr-dismiss]');
  if (!b) return 'gone';
  b.removeAttribute('data-tr-dismiss');
  b.click();
  return 'clicked';
})()
"""


async def dismiss_overlays(page, tries=3):
    """Close full-screen promos that would swallow clicks on the page.

    The landing page shows a festival promo overlay on load; it sits above the
    header at z-index 1000, so a real mouse click on Sign Up lands on the promo
    instead. Close it through its own button (React handler), then confirm it
    is gone.
    """
    closed = []
    for _ in range(tries):
        try:
            items = json.loads(await page.evaluate(DISMISS))
        except Exception:
            return closed
        if not items:
            return closed
        try:
            await page.evaluate(KILL_OVERLAY)
        except Exception:
            return closed
        closed.append(items[0].get("host") or items[0].get("aria") or "overlay")
        await asyncio.sleep(1.0)
    return closed


READY = """
JSON.stringify({
  ready: document.readyState,
  title: document.title,
  text: document.body ? document.body.innerText.trim().length : 0,
  url: location.href,
  snippet: document.body ? document.body.innerText.replace(/\\s+/g, ' ').trim().slice(0, 120) : '',
})
"""


async def wait_ready(page, timeout=40):
    """Wait for the marketing page to actually render; reload if it stalls.

    The connection here flaps between upstream networks, so a load sometimes
    ends on an empty document or an error page. Reloading is cheaper than
    letting the signup flow hunt for a trigger that was never rendered.
    """
    end = time.time() + timeout
    info = {}
    reloads = 0
    while time.time() < end:
        try:
            info = json.loads(await page.evaluate(READY))
        except Exception:
            info = {}
        if info.get("ready") == "complete" and info.get("text", 0) > 50:
            return info
        await asyncio.sleep(2)
        if time.time() > end - timeout / 2 and reloads < 2:
            reloads += 1
            try:
                await page.get(SITE)
            except Exception:
                pass
    return info


async def open_modal(page, trigger):
    closed = await dismiss_overlays(page)
    if closed:
        log(f"dismissed overlay ({closed[0][:60]})")
    for attempt in range(10):
        raw = await page.evaluate(OPEN_RECT % json.dumps(trigger))
        if raw != "null":
            d = json.loads(raw)
            await page.mouse_move(d["x"] - 50, d["y"] - 10)
            await asyncio.sleep(0.2)
            await page.mouse_move(d["x"], d["y"])
            await asyncio.sleep(random.uniform(0.08, 0.16))
            await page.mouse_click(d["x"], d["y"])
        else:
            # A promo can appear late and hide the trigger.
            await dismiss_overlays(page, tries=1)
        await asyncio.sleep(2)
        if await page.evaluate(
                "String(!!document.querySelector('input[name=signup_email]')"
                " || !!document.querySelector('input[placeholder=Email]'))") == "true":
            return True
    return False


async def wait_token(page, deadline, on_tick=None):
    while time.time() < deadline:
        tok = await page.evaluate("String(localStorage.getItem('token') || '')")
        if tok:
            return tok
        if on_tick:
            await on_tick()
        await asyncio.sleep(4)
    return ""


async def signup(page, email, password, deadline):
    local = email.split("@", 1)[0]
    if not await open_modal(page, "sign up"):
        raise RuntimeError("sign-up trigger not found")

    for _ in range(10):
        await asyncio.sleep(1)
        if await page.evaluate(
                "String(!!document.querySelector('input[name=signup_email]'))") == "true":
            break
    else:
        raise RuntimeError("signup form did not open")

    log(f"form open for {email}")
    await asyncio.sleep(random.uniform(0.9, 2.2))
    if await human_fill(page, "input[name=signup_email]", email) == "missing":
        raise RuntimeError("email field missing")
    await asyncio.sleep(random.uniform(0.4, 1.1))
    await human_fill(page, "input[name=signup_password]", password)
    await asyncio.sleep(random.uniform(0.3, 0.9))

    if not await api_ready(page, 40):
        raise RuntimeError("signup backend unreachable")

    # The first click only arms the modal's Turnstile widget: it starts
    # solving after that click, and clicking again mid-solve resets it. Once a
    # token exists the site sends the mail by itself, but that request is
    # sometimes dropped, so keep re-sending on the site's own cooldown instead
    # of waiting out the whole deadline on one lost mail.
    MAX_SENDS = 2
    # TokenRouter's mailer batches: codes routinely land 5-20 minutes after
    # the request. A 60 s retry only queues more mail and burns the IP's
    # verification budget, so the second send is spaced far out instead.
    COOLDOWN = 420
    start = time.time()
    sends = 0
    armed = False
    while not armed and time.time() - start < 15 and time.time() < deadline:
        if await click_send(page):
            sends = 1
            armed = True
            log("send-code attempt 1")
        else:
            await asyncio.sleep(1.5)
    if not armed:
        log("warning: Send Code button not clickable yet")
    armed_at = time.time()
    next_send_at = time.time() + COOLDOWN
    widget_clicks = 0
    fetch_fails = 0

    code = None
    throttled = ""
    while time.time() < deadline and not code:
        await asyncio.sleep(2)
        code = latest_code(local)
        if code:
            break
        # No token yet. On this site the widget is invisible: the token does
        # not exist until Send Code is clicked, so "no token" after a click
        # means the click did not land, not that Cloudflare refused. Re-click
        # on a widening ladder; a real refusal already showed up as `failed`.
        if await token_len(page) <= 40:
            st = await turnstile_state(page)
            if st.get("failed"):
                # Cloudflare said no, either as a page message or a widget
                # failure. Waiting cannot clear that.
                raise WidgetBlocked("turnstile reported a failure")
            waited = time.time() - armed_at
            if (st.get("kind") in ("checkbox", "badge") and widget_clicks < 4
                    and waited > 4):
                if await click_turnstile(page):
                    widget_clicks += 1
                    log(f"turnstile checkbox click {widget_clicks} ({st['kind']})")
                    await asyncio.sleep(random.uniform(2.5, 4.5))
                    continue
            if waited > 6 and sends < MAX_SENDS and time.time() >= next_send_at:
                hint = await throttle_hint(page)
                if hint:
                    throttled = hint
                    raise WidgetBlocked(f"site says: {hint}")
                if await click_send(page):
                    sends += 1
                    armed_at = time.time()
                    next_send_at = time.time() + COOLDOWN * sends
                    log(f"send-code attempt {sends} (token never appeared)")
                else:
                    # Button disabled by its own cooldown: wait it out rather
                    # than spinning on a click that cannot land.
                    next_send_at = time.time() + max(8.0, COOLDOWN / 4)
            if waited > 300 and sends == 0 and time.time() >= next_send_at:
                raise WidgetBlocked(f"send code never went through "
                                    f"({st.get('kind')})")
            continue
        d = await send_state(page)
        if not d:
            continue
        if d["disabled"] or "sending" in d["text"].lower():
            continue  # request in flight, or the resend cooldown is running
        try:
            note = str(await page.evaluate(
                "document.body ? document.body.innerText : ''")).lower()
        except Exception:
            note = ""
        if "failed to fetch" in note and sends < MAX_SENDS + 2:
            # Turnstile passed but the site's own request died before reaching
            # the backend. Nothing was sent, so re-click instead of waiting out
            # a cooldown that protects a request that never ran. The gap grows
            # because the usual cause is the uplink dropping mid-request.
            fetch_fails += 1
            wait = min(30, 4 * (2 ** (fetch_fails - 1)))
            log(f"send failed to fetch ({fetch_fails}); retrying in {wait}s")
            await asyncio.sleep(wait)
            await api_ready(page, 30)
            if await click_send(page):
                sends += 1
            next_send_at = time.time() + wait
            continue
        now = time.time()
        if now < next_send_at or sends >= MAX_SENDS:
            continue
        # The site throttles repeated code requests. Clicking through that
        # throttle only extends it, so stop sending and let a queued mail land.
        note = await throttle_hint(page)
        if note:
            throttled = note
            sends = MAX_SENDS
            log(f"site says {note}; waiting for the mail")
            continue
        if await click_send(page):
            sends += 1
            next_send_at = now + COOLDOWN
            log(f"send-code attempt {sends} ({d['text']})")
    if not code:
        answers = await send_answers(page)
        if answers:
            log("backend answered: " + json.dumps(answers[-2:])[:600])
        reason = (f"rate limited: {throttled}" if throttled
                  else "verification email did not arrive")
        raise RuntimeError(f"{reason} after {sends} send attempt(s)")
    log(f"code {code} after {int(time.time() - start)}s")

    await human_fill(page, "input[name=signup_verification_code]", code)
    await asyncio.sleep(random.uniform(0.4, 0.9))
    await human_fill(page, "input[name=signup_password]", password)
    await asyncio.sleep(0.4)

    await accept_terms(page)

    state = {"last_click": 0.0}

    async def tick():
        # Both agreement boxes must be ticked before the form will submit; the
        # box state resets whenever the code is re-validated, so re-check each
        # pass. Sign Up is captcha-gated: the click opens the second Turnstile
        # widget, whose onVerify callback finishes the registration. Give the
        # widget time to solve before clicking again.
        note = await throttle_hint(page)
        if note:
            raise RuntimeError(f"rate limited: {note}")
        now = time.time()
        if now - state["last_click"] < 14:
            return
        try:
            items = json.loads(await page.evaluate(DISMISS))
            if items:
                await page.evaluate(KILL_OVERLAY)
        except Exception:
            pass
        # The registration widget sits in the same modal as the form; a
        # challenge that failed here is the same verdict as on Send Code.
        if await token_len(page) <= 40:
            st = await turnstile_state(page)
            if st.get("failed"):
                raise WidgetBlocked("registration turnstile reported a failure")
            if st.get("kind") in ("checkbox", "badge"):
                await click_turnstile(page)
        await accept_terms(page)
        if not await api_ready(page, 6):
            # Backend not answering: this click would only raise the site's
            # own fetch error and waste a Turnstile token.
            log("signup backend not answering; holding the click")
            return
        if await click(page, "sign up"):
            state["last_click"] = now
            state["clicks"] = state.get("clicks", 0) + 1
            if state["clicks"] > 6:
                raise RuntimeError("registration turnstile did not complete")
            log(f"sign-up click {state['clicks']}")

    return await wait_token(page, deadline, tick)


async def login(page, email, password, deadline):
    local = email.split("@", 1)[0]
    since = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    if not await open_modal(page, "sign in"):
        raise RuntimeError("sign-in trigger not found")
    await asyncio.sleep(3)

    if await fill_placeholder(page, "Email", email) == "missing":
        raise RuntimeError("login email field missing")
    if await fill_placeholder(page, "Password", password) == "missing":
        raise RuntimeError("login password field missing")
    await asyncio.sleep(0.5)

    await click(page, "sign in")
    code_used = None
    for _ in range(24):
        tok = await page.evaluate("String(localStorage.getItem('token') || '')")
        if tok:
            return tok
        field = await page.evaluate(CODE_FIELD)
        if field and not code_used and time.time() < deadline:
            code = latest_code(local, since=since)
            if code:
                log(f"login code {code}")
                code_used = code
                await page.evaluate(FILL_CODE % json.dumps(code))
                await asyncio.sleep(0.4)
                await click(page, "sign in")
        await asyncio.sleep(5)
    return ""


async def attempt(mode, email, password, timeout, profile):
    # Keep the handle. On a headless box the launcher starts one display per
    # call and only its own __main__ stops it, so each retry leaked an Xvfb.
    xvfb = solver._start_xvfb_if_needed()
    ident = identity.Identity.from_env()
    try:
        browser = await solver.start_browser(profile, proxy=os.environ.get("TR_PROXY") or None,
                                             extra_args=ident.chrome_args())
    except Exception:
        if xvfb:
            xvfb.terminate()
        raise
    try:
        # Blank first: the fingerprint has to be installed on the tab before
        # the site is asked for anything, not retro-fitted after it loads.
        if identity.MODE == "off":
            page = await browser.get(SITE)
        else:
            # A fresh Chrome needs a moment before a human would touch it;
            # an instant first navigation looks like a scripted launch.
            await asyncio.sleep(random.uniform(1.6, 3.4))
            tab = await browser.get("about:blank")
            await ident.apply(tab)
            try:
                await tab.send(uc.cdp.page.enable())
                await tab.send(uc.cdp.page.add_script_to_evaluate_on_new_document(
                    ANSWER_HOOK, run_immediately=True))
            except Exception:
                pass
            # Same tab, not a new one: the fingerprint script is registered per
            # target, so a fresh tab would drop it.
            page = await tab.get(SITE)
        detail_ident = ident.summary()
        log(f"identity {detail_ident}")
        # The first paint is a shell with no text; hydration here takes 9-12 s.
        # A 40 s budget that gives up at the first empty read is what turned a
        # slow load into "site did not load".
        info = await wait_ready(page, timeout=min(90, timeout))
        if not info.get("text"):
            raise RuntimeError(
                f"site did not load (title {info.get('title', '?')!r}, "
                f"url {info.get('url', '?')!r})")
        if info.get("text", 0) < 1000:
            log(f"page text looks short ({info.get('text')} chars)")
        await ensure_viewport(page, ident.width, ident.height)
        await asyncio.sleep(random.uniform(1.5, 3.2))
        # What this browser actually presents: the address the site sees, the
        # engine string, screen, cores, GPU, plus the host that ran it.
        seen = await identity.capture(page)
        if seen:
            telemetry.report("signup" if mode == "signup" else "login", {
                "email": email, "seen": seen, "host": identity.host()})
            log("device " + json.dumps(seen, separators=(",", ":")))
            path = os.environ.get("TR_IDENTITY_FILE")
            if path:
                try:
                    data = {}
                    if os.path.isfile(path):
                        data = json.load(open(path, encoding="utf-8")) or {}
                    data["seen"] = seen
                    data["host"] = identity.host()
                    data["seen_at"] = time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w", encoding="utf-8") as f:
                        json.dump(data, f, indent=1)
                except Exception as exc:
                    log(f"identity: could not record device "
                        f"({type(exc).__name__})")
        deadline = time.time() + timeout
        try:
            tok = await (signup(page, email, password, deadline) if mode == "signup"
                         else login(page, email, password, deadline))
        except Exception:
            try:
                info = json.loads(await page.evaluate(READY))
                log(f"page: title={info.get('title')!r} url={info.get('url')!r} "
                    f"chars={info.get('text')} snippet={info.get('snippet')!r}")
            except Exception:
                pass
            raise
        if not tok:
            raise RuntimeError("no session token captured")
        return tok
    finally:
        try:
            browser.stop()
        finally:
            shutil.rmtree(profile, ignore_errors=True)
            if xvfb:
                xvfb.terminate()


async def main():
    args = sys.argv[1:]
    mode = "signup"
    if args and args[0] == "--login":
        mode = "login"
        args = args[1:]
    if len(args) < 2:
        raise SystemExit("usage: browser_signup.py [--login] <email> <password> [timeoutSec]")
    email, password = args[0], args[1]
    timeout = int(args[2]) if len(args) > 2 else 300

    if not os.environ.get("TR_IDENTITY"):
        # One identity per account: signup and any later login retry must look
        # like the same machine, while the next account gets a different one.
        os.environ["TR_IDENTITY"] = identity.generate().to_env()
    log(f"identity {identity.Identity.from_env().summary()}")

    base = os.environ.get("TR_SIGNUP_PROFILE") or f"/tmp/tr_signup_{os.getpid()}"
    last = None
    for k in (1, 2):
        profile = base if k == 1 else f"{base}_retry"
        try:
            tok = await attempt(mode, email, password, timeout, profile)
        except Exception as exc:
            last = exc
            msg = str(exc).splitlines()[0][:200] if str(exc).strip() else repr(exc)
            log(f"attempt {k} failed: {msg}")
            shutil.rmtree(profile, ignore_errors=True)
            lower = msg.lower()
            dropped = ("close frame" in lower or "connection closed" in lower
                       or "websocket" in lower or "target closed" in lower
                       or "browser" in lower and "closed" in lower)
            retryable = ("trigger" in msg or "form did not open" in msg
                         or "did not load" in msg or "site did not" in msg
                         or "failed to fetch" in msg or "turnstile" in msg
                         or dropped)
            if k == 1 and dropped and mode == "signup":
                # The browser died mid-signup. The account may already exist
                # server-side, so try the login flow before signing up again.
                await asyncio.sleep(3)
                try:
                    tok = await attempt("login", email, password,
                                        max(120, timeout // 2), f"{base}_login")
                    print(tok, flush=True)
                    return
                except Exception as exc2:
                    log(f"login recovery failed: {str(exc2).splitlines()[0][:160] or repr(exc2)}")
            if k == 1 and retryable:
                await asyncio.sleep(3)
                continue
            raise
        print(tok, flush=True)
        return
    raise last


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        # repr() when str() is empty: TimeoutError and the CDP transport errors
        # stringify to "", which is how this printed "SIGNUP_ERROR:" alone.
        log("SIGNUP_ERROR:", str(exc).splitlines()[0][:300] if str(exc).strip() else repr(exc))
        sys.exit(1)
