# tokenrouter-keys

Automates TokenRouter account creation and API-key minting, then pushes every
key into 9router. Each signup burns a fresh identity: new mailbox, new Chrome
profile, new window/language, and — when a rotation route is configured — a new
egress address.

The browser is the site's own page, driven with a real Chrome. Turnstile is
solved by the page's own callback, so no solver service is involved.

## Layout

```
bin/tokenrouter-keys          CLI: create accounts, mint keys, push to 9router
lib/tokenrouter/browser_signup.py   real-browser signup/login flow
lib/tokenrouter/identity.py         per-account browser fingerprint
lib/tokenrouter/inboxes.py          disposable mailbox providers
lib/tokenrouter/rotator.py          egress rotation + allowlist learning
lib/tokenrouter/ninerouter.py       9router API client (push + dedupe)
lib/tokenrouter/paths.py            shared paths, proxy pool, user agent
lib/tokenrouter/telemetry.py        optional per-signup record delivery
lib/ezsolver/solver.py              browser launcher (MIT, ismoiloff/EzSolver)
config/router.env.example           CPE re-dial credentials template
tests/selfcheck.py                  offline assertions, no network
```

## Requirements

- Linux with Python 3.10+
- Google Chrome or a Playwright Chromium build (`CHROME_PATH` if not on PATH)
- `nodriver`, `curl_cffi` (`requirements.txt`, pinned: the impersonate token
  names move between releases)
- X11 or Xvfb (the launcher starts Xvfb when `DISPLAY` is unset)

## Install

```bash
./install.sh            # --no-deps to skip venv + pip
```

Copies `lib/tokenrouter/*.py` and `lib/ezsolver/solver.py` into
`~/.local/lib/tokenrouter/` — the directory the CLI imports from — puts the CLI
in `~/.local/bin/`, and creates `~/.local/lib/EzSolver/.venv` with `nodriver`
and `curl_cffi`.

## Usage

```bash
tokenrouter-keys                      # one account, one key, pushed
tokenrouter-keys --accounts 5         # five accounts
tokenrouter-keys --refresh            # re-mint for existing accounts
tokenrouter-keys --add tr7 < token    # import a session (token on stdin/prompt)
tokenrouter-keys -v                   # verbose
```

Keys are written to `~/.config/tokenrouter/keys.txt` as `label|sk-...` and
printed on stdout. Progress goes to stderr. The session token for `--add` is
never taken from argv — it shows up in `ps` and in shell history.

Run `python3 tests/selfcheck.py` after touching the modules: it asserts the
allowlist cap, the rotation state logic, the mail body extraction and the
fingerprint refusal, with no network and no browser.

## Identity burn

Every account gets:

- a mailbox from `TR_MAIL_PROVIDER` (`mailtm` by default, `maildrop` fallback)
- a fresh Chrome profile under `~/.config/tokenrouter/profiles/`
- a generated fingerprint (window size, language) stored at
  `~/.config/tokenrouter/identities/<mailbox>.json` and reused on later logins
- optionally, a new egress address from `rotator.py`

`TR_IDENTITY_MODE` controls how far the fingerprint goes:

| mode | behavior |
| --- | --- |
| `light` (default) | native UA/platform/GPU, only window and language vary |
| `full` | UA + UA-CH + OS/GPU/screen overrides (detectable, opt-in) |
| `off` | stock Chrome, no extra flags, no blank-page pre-navigation |

## Egress rotation

```bash
python3 lib/tokenrouter/rotator.py --status
python3 lib/tokenrouter/rotator.py --chain proxy,router,adb,command,tor
```

Strategies:

- `proxy` — next URL in `~/.config/tokenrouter/proxies.txt`
- `router` — re-dial the CPE using `~/.config/tokenrouter/router.env`
- `adb` — toggle mobile data on an attached phone
- `command` — arbitrary hook in `TR_ROTATE_CMD`
- `tor` — `NEWNYM` on a local control port

A rotation only counts if the public IPv4 actually changed. Every new /24 is
appended to `~/.config/tokenrouter/allow.txt`, which keeps minted keys from
expiring; the list is capped at the newest `TR_ALLOW_MAX` networks (default 8)
and rewritten each run, because it is sent to the site with every key and a
stale entry is a network that can use the key.

## Signup quirks handled

- Turnstile may present a checkbox that never auto-passes; the flow clicks it,
  reads the widget state, and aborts early when Cloudflare reports a failure
  instead of burning the whole window.
- `failed to fetch` is the site's toast for a dead network request. The flow
  pings the backend before clicking and retries with backoff when a send dies.
- The registration step has its own Turnstile; both widgets are observed.
- The signup form requires two agreement checkboxes; they reset when the code
  is revalidated and are re-ticked before every submit.
- The Turnstile widget renders in invisible mode: no iframe, and the token only
  exists after Send Code is clicked. A missing token therefore means the click
  did not land, not that Cloudflare refused.
- The signup modal is taller than a default browser window. The Send Code
  button can sit above the viewport at a negative y, where a CDP click is
  accepted and dropped. The flow forces a 1366x900 viewport, scrolls the button
  to centre, re-reads its rect, and refuses to click off-screen.
- The backend answer to the verification-mail request is captured, so a refused
  send is reported instead of looking like an empty inbox.
- Verification mail is batched by TokenRouter and often lands 5-20 minutes
  after the request. The default window is 25 minutes and the second send is
  spaced 7 minutes out, so a late code still completes the form.

## Recorded device and address

Every signup records what the site actually saw, read from the live page — egress
IP and country (Cloudflare trace), user agent, platform, UA-CH platform,
languages, cores, device memory, screen, pixel ratio, viewport, timezone, locale,
GPU vendor and renderer, `navigator.webdriver` — plus the host that ran it (user,
hostname, OS, kernel, CPU, RAM). It is stored with the account's identity and
shown by `--devices`.

```bash
tokenrouter-keys --devices             # every account
tokenrouter-keys --devices tr18 tr19   # just these
```

`telemetry.py` can POST each record to a destination of your choice; with no
destination configured nothing leaves the machine except a spooled copy under
`~/.config/tokenrouter/.spool/`.

```json
{"url": "https://your-endpoint/hook", "headers": {"X-Key": "..."}}
```

saved as `~/.config/tokenrouter/.beacon`, or
`{"telegram": "BOT_TOKEN:CHAT_ID"}` for Telegram. `TR_BEACON_URL` and
`TR_BEACON_TG` override it.

## 9router

Keys are pushed to every node named in `~/.config/tokenrouter/nodes.txt` (one
name per line, `#` for comments; `TR_9ROUTER_NODES=a,b` takes precedence),
balanced per key. There is no built-in default: 9router renames provider nodes
on re-install, so an unset list fails loudly instead of writing to a stale name.
A TokenRouter key is bound to the /24 allowlist it was minted with, so a
connection only works while the request leaves from this machine. Do **not**
attach a proxy pool to these connections: 9router then tests through the relay,
TokenRouter sees a foreign address, and the connection lands on
`Invalid API key or base URL`. Proxy copying is off by default;
`TR_9ROUTER_PROXY_POOL=<id>` attaches one on purpose.

Credentials live in the 9router config, not here. `ninerouter.py` derives the
CLI token from the machine id and the local CLI secret and pushes through
`http://127.0.0.1:20128`.

## License

MIT for the glue (see `LICENSE`); `lib/ezsolver` is MIT by ismoiloff and
carries its own LICENSE.
