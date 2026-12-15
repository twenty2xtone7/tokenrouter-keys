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

## Mailbox

The signup form drops mail to disposable domains — mail.tm's `euploading.com` is
refused outright, and the click only registers as "Sent" on a domain it accepts.
Three sources:

| `TR_MAIL_PROVIDER` | what it needs |
| --- | --- |
| `mailtm` (default) | nothing; the form usually refuses the domain |
| `maildrop` | nothing; same class of domain |
| `imap` | `TR_MAIL_ADDR`, `TR_MAIL_PASS` (app password); optional `TR_MAIL_IMAP_HOST` (default `imap.gmail.com`), `TR_MAIL_IMAP_USER`, `TR_MAIL_IMAP_FOLDER` |

An exported `TR_MAIL_ADDR` is used as-is instead of minting a new address:

```bash
TR_MAIL_PROVIDER=imap TR_MAIL_ADDR=you@gmail.com TR_MAIL_PASS='app password' \
  tokenrouter-keys -v tr1
```

The IMAP reader searches the last day, fetches the newest few messages once
every 10 s, and matches the code in the body (chunked bodies and HTML parts
included).

## Identity burn

Every account gets:

- a mailbox from `TR_MAIL_PROVIDER` (see above)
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

## 9router

Keys are pushed to every node named in `~/.config/tokenrouter/nodes.txt` (one
name per line, `#` for comments; `TR_9ROUTER_NODES=a,b` takes precedence),
balanced per key. There is no built-in default: 9router renames provider nodes
on re-install, so an unset list fails loudly instead of writing to a stale name.
Credentials live in the 9router config, not here. `ninerouter.py` derives the
CLI token from the machine id and the local CLI secret and pushes through
`http://127.0.0.1:20128`.

## License

MIT for the glue (see `LICENSE`); `lib/ezsolver` is MIT by ismoiloff and
carries its own LICENSE.
