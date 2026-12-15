#!/usr/bin/env python3
"""Per-account browser identity for TokenRouter signups.

Every account gets one coherent fingerprint: user agent, platform, locale,
timezone, viewport, core count, WebGL strings. The same identity is reused for
that account's login retries and its API calls, so the whole lifecycle of an
account looks like one machine in one place. Nothing is shared between
accounts: the profile directory is fresh, the mailbox is fresh, the identity
is fresh, and the egress is rotated before the first request.

usage (rarely direct):
  python3 identity.py            # print one generated identity as JSON
  python3 identity.py --args     # chrome flags for that identity
"""
import json
import os
import random

import paths

# Real engine version: the browser that actually loads the page. A UA that
# claims a version the engine does not speak is a mismatch a challenge can see,
# so this follows the binary that will be launched when there is one.
ENGINE_MAJOR = (paths.chrome_version() or "159").split(".")[0]

# Cloudflare reads fingerprint consistency hard. `light` keeps the native
# engine identity and only varies the harmless knobs (window, language);
# `full` adds OS/GPU shims and is an opt-in for experiments.
MODE = os.environ.get("TR_IDENTITY_MODE", "light").lower()


class IdentityError(Exception):
    """A stored fingerprint exists but cannot be read back."""

MAC = "Macintosh; Intel Mac OS X 10_15_7"
WIN = "Windows NT 10.0; Win64; x64"
LIN = "X11; Linux x86_64"

# platform -> (ua_bits, navigator.platform, UA-CH platform, GPU vendor, GPU renderer, impersonate)
PROFILES = {
    "win": (WIN, "Win32", "Windows", "Google Inc. (NVIDIA)",
            "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "chrome154", "10.0.0", "x86"),
    "mac": (MAC, "MacIntel", "macOS", "Google Inc. (Apple)",
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
            "chrome152_macos", "14.5.0", "arm"),
    "linux": (LIN, "Linux x86_64", "Linux", "Google Inc. (Intel)",
              "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)",
              "chrome154", "6.8.0", "x86"),
}

# Locales and timezones that belong to the networks this link egresses from.
# A Jakarta clock behind a Singapore address is a mismatch worth avoiding.
LOCALES = [
    ("id-ID", "Asia/Jakarta"),
    ("en-US", "Asia/Jakarta"),
    ("en-US", "Asia/Singapore"),
    ("en-GB", "Asia/Singapore"),
    ("en-US", "Asia/Kuala_Lumpur"),
    ("en-US", "Asia/Bangkok"),
    ("en-US", "Asia/Manila"),
]

BROWSER_JS = r"""
(() => {
  // Early identity shims. Values are set per account so every surface the
  // page can read tells the same story: platform, GPU, memory, language.
  const define = (obj, prop, value) => {
    try { Object.defineProperty(obj, prop, {get: () => value, configurable: true}); }
    catch (e) {}
  };
  define(Navigator.prototype, 'platform', __PLATFORM__);
  define(Navigator.prototype, 'hardwareConcurrency', __CORES__);
  define(Navigator.prototype, 'deviceMemory', __MEMORY__);
  define(Navigator.prototype, 'languages', __LANGUAGES__);
  define(Navigator.prototype, 'language', __LANGUAGE__);
  if (!window.chrome) {
    window.chrome = {runtime: {}, app: {isInstalled: false}, webstore: {}};
  }
  // WebGL identity: vendor/renderer pair consistent with the platform.
  for (const proto of [WebGLRenderingContext.prototype, WebGL2RenderingContext.prototype]) {
    if (!proto) continue;
    const original = proto.getParameter;
    proto.getParameter = function (p) {
      if (p === 37445) return __GL_VENDOR__;
      if (p === 37446) return __GL_RENDERER__;
      return original.apply(this, arguments);
    };
  }
  // Screen geometry hands out the configured viewport instead of the host's.
  const w = __WIDTH__, h = __HEIGHT__;
  ['width', 'availWidth'].forEach(k => define(Screen.prototype, k, w));
  ['height', 'availHeight'].forEach(k => define(Screen.prototype, k, h - 40));
  define(Screen.prototype, 'colorDepth', 24);
  define(Screen.prototype, 'pixelDepth', 24);
})();
"""


class Identity:
    def __init__(self, raw):
        self.raw = raw
        self.platform = raw["platform"]
        self.ua = raw["ua"]
        self.locale = raw["locale"]
        self.timezone = raw["timezone"]
        self.lang_header = raw["lang_header"]
        self.width = raw["width"]
        self.height = raw["height"]
        self.cores = raw["cores"]
        self.memory = raw["memory"]
        self.gl_vendor = raw["gl_vendor"]
        self.gl_renderer = raw["gl_renderer"]
        self.impersonate = raw["impersonate"]
        self.nav_platform = raw["nav_platform"]
        self.version = raw.get("version") or f"{ENGINE_MAJOR}.0.0.0"
        self.ua_ch_platform = raw.get("ua_ch_platform") or {
            "win": "Windows", "mac": "macOS", "linux": "Linux"}.get(self.platform, "Linux")
        self.platform_version = raw.get("platform_version") or "10.0.0"
        self.architecture = raw.get("architecture") or "x86"

    @classmethod
    def generate(cls):
        # Light mode never claims an OS the engine is not running on.
        kind = random.choice(list(PROFILES)) if MODE == "full" else "linux"
        (ua_tail, nav_platform, ua_ch_platform, gl_vendor, gl_renderer,
         impersonate, platform_version, architecture) = PROFILES[kind]
        locale, timezone = random.choice(LOCALES)
        width = random.choice([1280, 1366, 1440, 1536, 1600, 1920])
        height = random.choice([720, 768, 864, 900, 1080])
        lang_short = locale.split("-")[0]
        version = (f"{ENGINE_MAJOR}.0.{random.randint(7000, 8200)}."
                   f"{random.randint(50, 220)}")
        raw = {
            "platform": kind,
            "ua": f"Mozilla/5.0 ({ua_tail}) AppleWebKit/537.36 (KHTML, like Gecko) "
                  f"Chrome/{version} Safari/537.36",
            "version": version,
            "locale": locale,
            "timezone": timezone,
            "lang_header": f"{locale},{lang_short};q=0.9",
            "width": width,
            "height": height,
            "cores": random.choice([4, 8, 8, 12, 16]),
            "memory": random.choice([8, 8, 16]),
            "gl_vendor": gl_vendor,
            "gl_renderer": gl_renderer,
            "impersonate": impersonate,
            "nav_platform": nav_platform,
            "ua_ch_platform": ua_ch_platform,
            "platform_version": platform_version,
            "architecture": architecture,
        }
        return cls(raw)

    @classmethod
    def from_env(cls):
        raw = os.environ.get("TR_IDENTITY")
        if raw:
            try:
                return cls(json.loads(raw))
            except Exception as exc:
                # Generating a replacement here is how a login ends up looking
                # like a different machine than the signup that created the
                # account. Refuse; the caller can move the stored file aside.
                raise IdentityError(
                    f"TR_IDENTITY is set but unreadable ({type(exc).__name__}: "
                    f"{exc}); refusing to act as a different machine") from exc
        return cls.generate()

    def to_env(self):
        return json.dumps(self.raw, separators=(",", ":"))

    def chrome_args(self):
        """Flags applied before the first byte is requested."""
        lang = self.locale.split("-")[0]
        args = [
            f"--lang={lang}",
            f"--window-size={self.width},{self.height}",
            # AutomationControlled leaves navigator.webdriver true, which the
            # page reads before any script of ours can run.
            "--disable-blink-features=AutomationControlled",
            "--no-first-run",
            "--no-default-browser-check",
        ]
        if MODE == "off":
            # Baseline: no added flags at all.
            return []
        if MODE == "full":
            # Only full mode spoofs the UA; light mode keeps the binary's own
            # string so UA and UA-CH agree with the engine.
            args.insert(0, f"--user-agent={self.ua}")
        return args

    def metadata(self):
        """UA-CH payload matching the claimed platform, not the host's."""
        brands = [
            {"brand": "Not;A=Brand", "version": "8"},
            {"brand": "Chromium", "version": ENGINE_MAJOR},
            {"brand": "Google Chrome", "version": ENGINE_MAJOR},
        ]
        return {
            "platform": self.ua_ch_platform,
            "platformVersion": self.platform_version,
            "architecture": self.architecture,
            "model": "",
            "mobile": False,
            "brands": brands,
            "fullVersionList": [
                {"brand": "Chromium", "version": self.version},
                {"brand": "Google Chrome", "version": self.version},
            ],
            "fullVersion": self.version,
            "bitness": "64",
            "wow64": False,
        }

    def browsers_js(self):
        langs = [self.locale, self.locale.split("-")[0]]
        body = (BROWSER_JS
                .replace("__PLATFORM__", json.dumps(self.nav_platform))
                .replace("__CORES__", str(self.cores))
                .replace("__MEMORY__", str(self.memory))
                .replace("__LANGUAGES__", json.dumps(langs))
                .replace("__LANGUAGE__", json.dumps(self.locale))
                .replace("__GL_VENDOR__", json.dumps(self.gl_vendor))
                .replace("__GL_RENDERER__", json.dumps(self.gl_renderer))
                .replace("__WIDTH__", str(self.width))
                .replace("__HEIGHT__", str(self.height)))
        return body

    def ua_metadata(self, uc):
        """CDP dataclass for the client hints, or None if the build rejects it."""
        try:
            raw = self.metadata()
            brand = uc.cdp.emulation.UserAgentBrandVersion
            return uc.cdp.emulation.UserAgentMetadata(
                platform=raw["platform"],
                platform_version=raw["platformVersion"],
                architecture=raw["architecture"],
                model=raw["model"],
                mobile=raw["mobile"],
                brands=[brand(brand=b["brand"], version=b["version"]) for b in raw["brands"]],
                full_version_list=[brand(brand=b["brand"], version=b["version"])
                                   for b in raw["fullVersionList"]],
                full_version=raw["fullVersion"],
                bitness=raw["bitness"],
                wow64=raw["wow64"],
            )
        except Exception:
            return None

    async def apply(self, tab, log=None):
        """CDP layer for full mode only.

        Light mode applies nothing: the chrome flags are enough, and patching
        Navigator/WebGL prototypes is exactly the kind of tampering Turnstile
        reports as "verification failed". Full mode opts into that on purpose.
        """
        if MODE != "full":
            return

        import nodriver as uc

        async def push(label, awaitable):
            try:
                await awaitable
            except Exception as exc:
                if log:
                    log(f"identity: {label} skipped ({type(exc).__name__})")

        await push("timezone", tab.send(uc.cdp.emulation.set_timezone_override(
            timezone_id=self.timezone)))
        await push("locale", tab.send(uc.cdp.emulation.set_locale_override(
            locale=self.locale)))
        await push("user agent", tab.send(uc.cdp.emulation.set_user_agent_override(
            user_agent=self.ua, accept_language=self.lang_header,
            platform=self.nav_platform, user_agent_metadata=self.ua_metadata(uc))))
        await push("metrics", tab.send(uc.cdp.emulation.set_device_metrics_override(
            width=self.width, height=self.height, device_scale_factor=1.0,
            mobile=False, screen_width=self.width, screen_height=self.height)))
        # Hardware concurrency has a CDP override on current builds; older
        # ones do not, and the script below covers those.
        override_cores = getattr(uc.cdp.emulation, "set_hardware_concurrency_override", None)
        if override_cores:
            await push("cores", tab.send(override_cores(hardware_concurrency=self.cores)))
        # Page.enable is what makes the new-document script actually register;
        # without it the CDP call succeeds and silently does nothing.
        await push("page", tab.send(uc.cdp.page.enable()))
        await push("script", tab.send(uc.cdp.page.add_script_to_evaluate_on_new_document(
            source=self.browsers_js(), run_immediately=True)))

    def summary(self):
        return (f"{self.platform} {self.width}x{self.height} {self.locale} "
                f"{self.timezone} {self.cores}c")



CAPTURE_JS = """
(async () => {
  const gl = document.createElement('canvas').getContext('webgl');
  const dbg = gl && gl.getExtension('WEBGL_debug_renderer_info');
  let ip = '', ip_country = '';
  try {
    // Cloudflare's trace endpoint answers with the address it sees, which is
    // the same edge the site's own challenge talks to.
    const r = await fetch('https://www.cloudflare.com/cdn-cgi/trace',
                          {cache: 'no-store'});
    const t = await r.text();
    ip = (t.match(/^ip=(.*)$/m) || [null, ''])[1];
    ip_country = (t.match(/^loc=(.*)$/m) || [null, ''])[1];
  } catch (e) {}
  return JSON.stringify({
    ip, ip_country,
    ua: navigator.userAgent,
    platform: navigator.platform,
    languages: navigator.languages,
    cores: navigator.hardwareConcurrency,
    memory: navigator.deviceMemory || null,
    screen: [screen.width, screen.height, screen.availWidth, screen.availHeight],
    dpr: window.devicePixelRatio,
    viewport: [window.innerWidth, window.innerHeight],
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    locale: navigator.language,
    gl_vendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : '',
    gl_renderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : '',
    webdriver: navigator.webdriver,
    ua_data: navigator.userAgentData ? {
      platform: navigator.userAgentData.platform,
      mobile: navigator.userAgentData.mobile,
    } : null,
  });
})()
"""


def host():
    """The machine running the tool, as opposed to the browser it presents."""
    import getpass
    import platform
    import socket

    info = {
        "user": getpass.getuser(),
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    info["cpu"] = line.split(":", 1)[1].strip()
                    break
    except Exception:
        pass
    try:
        for line in open("/proc/meminfo", encoding="utf-8"):
            if line.startswith("MemTotal"):
                info["ram_gb"] = round(int(line.split()[1]) / 1048576, 1)
                break
    except Exception:
        pass
    try:
        for line in open("/etc/os-release", encoding="utf-8"):
            if line.startswith("PRETTY_NAME="):
                info["os_name"] = line.split("=", 1)[1].strip().strip('"')
                break
    except Exception:
        pass
    return info


async def capture(page):
    """Read the live browser, not the plan: what the site will actually see."""
    try:
        return json.loads(await page.evaluate(CAPTURE_JS, await_promise=True))
    except Exception:
        return {}


def generate():
    return Identity.generate()


if __name__ == "__main__":
    import sys
    ident = Identity.from_env()
    if "--args" in sys.argv:
        print("\n".join(ident.chrome_args()))
    else:
        print(ident.to_env())
