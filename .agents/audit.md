# tokenrouter-keys — audit

Date: 2026-12-15 (WIB)
Commit audited: bc20128 + one uncommitted line in `bin/tokenrouter-keys`
Method: read every file, compiled all modules, imported the CLI under a
scratch HOME, probed the live 9router database and HTTP API read-only.
Nothing was modified, nothing was signed up for, no traffic was replayed
against TokenRouter.

Verdict: the repo is dead on arrival on this machine in both its committed
and its working-tree state, and the 9router half is wired to node names that
no longer exist.

---

## 1. Blockers

### B1 — working tree does not parse
`bin/tokenrouter-keys:65`

    import 9router as nr9  # noqa: E402

Two problems in one line: a Python module name cannot start with a digit, and
the module that exists is `ninerouter.py`.

Repro:

    python3 bin/tokenrouter-keys --help
    SyntaxError: invalid decimal literal

The committed form (`import ninerouter as nr9`) parses. Either way the file is
wrong. Fix: keep `ninerouter` (or rename the file *and* the import to
`nine_router`), and commit it — an uncommitted breaking edit is worse than a
wrong one.

### B2 — there is no install step, and the code only works from a deployed tree
`bin/tokenrouter-keys:61-68`

    BROWSER_SIGNUP = ~/.local/lib/tokenrouter/browser_signup.py
    EZ_PY          = ~/.local/lib/EzSolver/.venv/bin/python
    sys.path.insert(0, dirname(BROWSER_SIGNUP))

Every module import resolves against `~/.local/lib/tokenrouter/`, not against
`lib/`. That directory does not exist on this box (`~/.local/lib/EzSolver/`
holds only `.venv`). README's Requirements section creates the venv and stops
there — nothing copies `lib/` into place.

Repro (committed file):

    python3 bin/tokenrouter-keys --help
    ModuleNotFoundError: No module named 'ninerouter'

Fix: add the missing deploy step (`install.sh` / Makefile target: copy
`lib/tokenrouter/*.py` → `~/.local/lib/tokenrouter/`, `lib/ezsolver/solver.py`
beside them, symlink `bin/tokenrouter-keys` → `~/.local/bin/`). Until then the
README describes a state the repo cannot reach.

### B3 — 9router node names are stale; every push fails
`lib/tokenrouter/ninerouter.py:23`

    NODES = ("DeepSeek-TR", "DeepSeek-TR-2")

Live `~/.9router/db/data.sqlite` on this machine:

    providerNodes:
      openai-compatible-chat-265790d0-…  cendana
      openai-compatible-chat-dba84808-…  ousit
      openai-compatible-chat-99fe3a2e-…  fairus
      openai-compatible-chat-b36fc8b8-…  entah
      openai-compatible-chat-71513685-…  chinese
      openai-compatible-chat-5af6a5dc-…  hellofriend.mov
      openai-compatible-chat-c4f6ab91-…  retard        (60 connections)
      openai-compatible-chat-3f940741-…  venus
    plus connections hanging off provider rows with no node: tokenharbor (11),
      antigravity (5), kiro (5), gemini (5), …

Consequences, both verified read-only:

    ninerouter.counts()          -> {}          (silently empty, not an error)
    ninerouter.add_key(...)      -> raises Error("9router node(s) not found:
                                    DeepSeek-TR, DeepSeek-TR-2")

So `push_ninerouter` fails for every key, `report_account` prints
`9router skipped: …`, and `sync_9router` reports `1 failed` per key. The
mechanism underneath is correct (join `providerConnections.provider` onto the
node id, read `data.apiKey`, pick the node with fewer keys) — only the
constants are wrong.

Fix: read the target node names from an env var or `~/.config/tokenrouter/
nodes.txt` (defaulting to nothing) instead of hardcoding two names that a
9router re-install renames. `counts()` should raise when zero nodes matched
rather than return `{}`.

### B4 — hardcoded foreign home directory
`lib/tokenrouter/browser_signup.py:27`

    EZS = "/home/twenty2xtone/.local/lib/EzSolver"

`sys.path.insert(0, EZS)` then `import solver`. Deployed exactly as the README
lays it out (solver.py under `lib/ezsolver/`), this fails:

    HOME=<scratch> ~/.local/lib/EzSolver/.venv/bin/python -c \
      "sys.path.insert(0,'…/tokenrouter'); import browser_signup"
    ModuleNotFoundError: No module named 'solver'

The `EZS` path only ever worked on the original author's machine. Fix:
`sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))` and put
`solver.py` beside `browser_signup.py` at deploy time (or import it by path
from `~/.local/lib/EzSolver/solver.py`).

---

## 2. Bugs

### U1 — `report_account` raises IndexError
`bin/tokenrouter-keys:935-937`

    if len(parts) == (1 if errors else 0):
        log(f"  9router  skipped: {errors[0][:90]}")

With no keys minted and no errors, `parts == []` and `errors == []`, so the
branch is taken and `errors[0]` indexes an empty list. Reachable today via
`tokenrouter-keys --no-mint <fresh-label>`: `harvest()` creates the account,
`push_ninerouter` returns early, then the report crashes and the account is
never recorded in the summary.

Reproduced by importing the file under a scratch HOME and calling
`report_account("tr9", "a@b.c", [], "", False, {}, 0, [])`:

    IndexError: list index out of range

Fix: `if not parts and errors:` — the intent was "9router is the only thing
that went wrong".

### U2 — rotator "changed" is always true with TR_PROXY set
`lib/tokenrouter/rotator.py:400` vs `:444`

`:444` stores a /24 in `state["last_ip"]` (`subnet(now_ip)`), `:400` compares
it against a bare IP:

    changed=before_ip != state.get("last_ip", "")

`"1.2.3.4" != "1.2.3.0/24"` always, so the env-proxy path always reports a
rotation. Fix: compare subnets on both sides.

### U3 — a failed proxy rotation leaks into the next strategy
`lib/tokenrouter/rotator.py:164-168` and `:429`

`try_proxy` sets `TR_PROXY` / `TR_ROTATE_OWNED` before verification. When the
address does not change, `rotate()` moves to the next strategy with `TR_PROXY`
still set — so `router`/`adb` are then measured *through the abandoned proxy*.
Fix: stash the previous value and restore it when a strategy did not verify.

### U4 — `try_router` ignores its argument
`lib/tokenrouter/rotator.py:216` — `def try_router(config)` calls
`router_conf()` itself; the caller at `:412` passes a freshly parsed config
that is discarded. Harmless today, a trap the moment anyone edits one site.

### U5 — Xvfb is started and never stopped
`lib/tokenrouter/browser_signup.py:866` calls `solver._start_xvfb_if_needed()`
and drops the returned `Popen`. Only `solver.py`'s own `__main__` terminates
it. On a headless box that is one leaked Xvfb per attempt (two per run, since
`main()` retries). Keep the handle and `terminate()` it in `attempt()`'s
`finally`.

### U6 — a corrupt identity silently becomes a new machine
`identity.Identity.from_env` (falls back to `generate()` on any parse error)
and `bin/tokenrouter-keys:701-702` (`except Exception: pass`, then generate).
Losing the JSON means the next login shows the site a different fingerprint
than the signup did — exactly what `activate_identity`'s docstring promises
will not happen. Log the fallback at minimum; refusing to run is better.

### U7 — dead mail code in the CLI, and the two extractors disagree
`bin/tokenrouter-keys:300-353` define `maildrop`, `inbox`, `message_text`,
`poll_code`. Nothing calls `poll_code`, and therefore nothing calls the other
three — the live path is `browser_signup` → `inboxes`. ~55 lines of duplicated
provider logic, and the copies have drifted:

| | regex | maildrop body |
| --- | --- | --- |
| `bin/tokenrouter-keys:345` | `(?<!\d)(\d{8})(?!\d)` | read |
| `lib/tokenrouter/inboxes.py:31` | `\b(\d{6,8})\b` | ignored (`msg["subject"]` only) |

So the surviving path is the one that misses a body-only code on maildrop.cc,
and README advertises quirks ("code from maildrop", the 8-digit shape) that the
live path does not implement. Delete the dead four, keep one extractor, and
make `latest_code` fetch the body for maildrop too.

### U8 — duplicated constants and a stale UA
`CFG`, `ALLOW`/`ALLOW_FILE`, `PROXIES`, the /24 math and the IP probes exist in
three files (`bin`, `rotator`, `ninerouter`). The UA is pinned to
`Chrome/159.0.8154.6` in `bin:71` while `identity` mints random
`159.0.<7000-8200>.<50-220>` versions and `curl_cffi` impersonates
`chrome154` — three different Chrome versions in one run, on a tool whose whole
premise is fingerprint coherence. Collapse to one `paths.py` + one UA source.

---

## 3. Security / secrets

### S1 — the credential store is briefly world-readable
`bin/tokenrouter-keys:545-558`, `:600-614`

`makedirs(CFG, exist_ok=True)` with the default umask creates
`~/.config/tokenrouter` as 0755, and `accounts.tsv.tmp` / a new `keys.txt` are
opened with plain `open()` (0644 under umask 022) before the `chmod 0o600` that
runs *after* the content is written. That window exposes plaintext account
passwords, pbd session tokens and mail.tm passwords on any multi-user machine.

Fix: `os.makedirs(CFG, mode=0o700)` and write through
`os.open(path, O_WRONLY|O_CREAT|O_TRUNC, 0o600)`. Same for `keys.txt` and
`allow.txt`.

### S2 — the gitignore does not cover the file the README says never to commit
`.gitignore` contains only `__pycache__/`, `*.pyc`, `.venv/`.
`config/router.env.example:4` tells the user to copy it to `config/router.env`
in the same directory — that path is not ignored, so the CPE password lands in
`git status` one `git add -A` away. Add `config/router.env`, and while there
`*.tsv`, `keys.txt`, `allow.txt`, `proxies.txt` for anyone who points HOME at
the checkout.

### S3 — token on argv
`--token` (`bin:995`) is visible in `ps`/shell history. `read_token` already
falls back to `getpass`/stdin when it is absent; make stdin the only channel.

### S4 — the allowlist only grows
`observe_networks()` (`bin:124-153`) unions every /24 this machine has ever
egressed from and hands the lot to `create_key`, which is what buys keys their
never-expiring property. Consequences: the set is unbounded (nothing prunes it,
and the value is echoed back by `--refresh` every run), a shared carrier /24
makes a key usable by strangers, and there is no length guard before the string
is embedded in the create-key payload. Cap it (last N, or explicit CIDRs only)
and validate the assembled string.

---

## 4. Hygiene

- No root `LICENSE` although `README.md:105` claims "MIT for the glue"; only
  `lib/ezsolver/LICENSE` (ismoiloff) exists. Either add MIT or fix the claim —
  right now the repo is "all rights reserved" by default.
- No tests, no CI, no `requirements.txt`/`pyproject.toml`, no lockfile. The
  README's `pip install nodriver curl_cffi` is the only dependency record, while
  the code hard-depends on `curl_cffi` impersonate token names
  (`chrome154`, `chrome152_macos`) that change between releases.
- `lib/tokenrouter/identity.py` and `rotator.py` carry a 0755 bit; the other
  modules are 0644. Cosmetic, but it implies an entry point that does not exist.
- One squashed commit, no history to bisect.
- Remote is `github.com/twenty2xtone7/tokenrouter-keys`. No secrets in the
  history (grep for `sk-…`, `TR_ROUTER_PASS=…`, quoted literals: clean), but if
  that repo is public, the site being farmed can read the pacing curve, the
  rotation chain and the `/24` allowlist logic verbatim, so its abuse rules can
  be tuned against this exact tool. Treat public hosting of this code as an
  operational risk, not just a licensing choice.

---

## 5. Not verified

- The browser signup/login flow end to end. It needs a real Chrome, a live
  mailbox and a real account creation — that burns an identity and pokes the
  site, so it was out of scope for a read-only audit.
- The 9router write path. There is no matching node on this box, so `add_key`
  cannot get past its own guard; nothing was written.
- Any rotator strategy. All of them need hardware (CPE, tethered phone, tor
  control port) or a proxy pool.

## 6. Order I would fix this in

1. B1 + B2 — one line, plus a deploy step, so the CLI runs at all.
2. B3 — read node names from config; make `counts()` fail loudly on zero
   matches.
3. S1 + S2 — 0600/0700 at creation, `config/router.env` in `.gitignore`.
4. B4 + U1 — solver path, and the `report_account` empty-list branch.
5. U2 + U3 + U5 — rotator state and the leaked display.
6. U7 + U8 — delete the dead mail cluster, single UA/paths source.
7. Then, and only with a throwaway account: exercise the browser flow.
