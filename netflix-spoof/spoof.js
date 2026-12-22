/*
 * Netflix browser-check spoof — payload executed in the page's MAIN world via
 * chrome.scripting (registered MAIN-world content script + executeScript
 * fallback, see background.js). Browser-injected, so page CSP cannot block it.
 * Works on Chrome 109+ (no manifest "world" key required).
 *
 * KEEP IN SYNC: the User-Agent / platform values in PROFILE below must match
 * rules.json (the declarativeNetRequest header overrides).
 *
 * Phase A  — fake navigator.userAgent / userAgentData / platform (page-JS-visible).
 * Phase B  — capability probes from akiraClient module 93472:
 *            canPlayType, MediaSource.isTypeSupported, requestMediaKeySystemAccess,
 *            WebKitMediaKeys (FairPlay), SilverlightVersion.
 *            Default mode prefers the REAL answer and only fabricates when the
 *            real browser says "no", so genuine Widevine playback keeps working.
 * Phase B2 — hook window.netflix so the server-provided reactContext models
 *            (browserInfo / playerModel.playbackSupport / akiraBrowserCheck)
 *            are patched before any consumer reads them.
 */
(() => {
  "use strict";

  // Idempotency guard: a second run must NOT redefine the window.netflix
  // accessor (that would discard the stored value and break the page).
  if (window.__nfxSpoofLoaded) return;
  Object.defineProperty(window, "__nfxSpoofLoaded", {
    value: true,
    configurable: false,
    enumerable: false,
    writable: false
  });

  // ── PROFILE (keep in sync with ../rules.json) ─────────────────────────────
  const PROFILE = {
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.109 Safari/537.36",
    platform: "Win32",
    uaData: {
      mobile: false,
      platform: "Windows",
      brands: [
        { brand: "Not_A Brand", version: "8" },
        { brand: "Chromium", version: "120" },
        { brand: "Google Chrome", version: "120" }
      ],
      highEntropy: {
        architecture: "x86",
        bitness: "64",
        fullVersionList: [
          { brand: "Not_A Brand", version: "8.0.0.0" },
          { brand: "Chromium", version: "120.0.6099.109" },
          { brand: "Google Chrome", version: "120.0.6099.109" }
        ],
        model: "",
        platform: "Windows",
        platformVersion: "10.0.0",
        uaFullVersion: "120.0.6099.109",
        wow64: false
      }
    },
    // true = always fabricate answers, even when the real browser supports it
    forceFake: false
  };

  const safe = (label, fn) => {
    try {
      fn();
    } catch (e) {
      console.debug("[netflix-spoof] " + label + " failed:", e);
    }
  };

  // ── Phase A: UA / client hints / platform ─────────────────────────────────
  safe("userAgent", () => {
    Object.defineProperty(Navigator.prototype, "userAgent", {
      configurable: true,
      get: () => PROFILE.userAgent
    });
  });

  safe("platform", () => {
    Object.defineProperty(Navigator.prototype, "platform", {
      configurable: true,
      get: () => PROFILE.platform
    });
  });

  safe("userAgentData", () => {
    const high = PROFILE.uaData.highEntropy;
    const fakeUAData = {
      brands: PROFILE.uaData.brands,
      mobile: PROFILE.uaData.mobile,
      platform: PROFILE.uaData.platform,
      getHighEntropyValues(hints) {
        const out = {
          platform: high.platform,
          mobile: PROFILE.uaData.mobile,
          brands: PROFILE.uaData.brands
        };
        for (const h of hints || []) {
          if (Object.prototype.hasOwnProperty.call(high, h)) out[h] = high[h];
        }
        return Promise.resolve(out);
      },
      toJSON() {
        return {
          brands: this.brands,
          mobile: this.mobile,
          platform: this.platform
        };
      }
    };
    Object.defineProperty(Navigator.prototype, "userAgentData", {
      configurable: true,
      get: () => fakeUAData
    });
  });

  // ── Phase B: capability probes ────────────────────────────────────────────

  // <video>.canPlayType() — used for H.264 / VP8 / VP9 / HLS / mp4a detection.
  safe("canPlayType", () => {
    const orig = HTMLMediaElement.prototype.canPlayType;
    HTMLMediaElement.prototype.canPlayType = function (type) {
      if (!PROFILE.forceFake && typeof orig === "function") {
        try {
          const real = orig.call(this, type);
          if (real === "probably" || real === "maybe") return real;
        } catch (e) {
          /* fall through to fabricated answer */
        }
      }
      return "probably";
    };
  });

  // MediaSource.isTypeSupported() — MSE detection (MP4 / WebM / audio).
  safe("MediaSource", () => {
    for (const name of ["MediaSource", "WebKitMediaSource"]) {
      const Real = window[name];
      if (typeof Real !== "function") continue;
      const proxy = new Proxy(Real, {
        get(target, prop, receiver) {
          if (prop === "isTypeSupported") {
            return (type) => {
              if (!PROFILE.forceFake) {
                try {
                  if (target.isTypeSupported(type)) return true;
                } catch (e) {
                  /* fall through */
                }
              }
              return true;
            };
          }
          const value = Reflect.get(target, prop, receiver);
          return typeof value === "function" ? value.bind(target) : value;
        }
      });
      Object.defineProperty(window, name, {
        configurable: true,
        writable: true,
        value: proxy
      });
    }
  });

  // navigator.requestMediaKeySystemAccess() — Widevine / PlayReady detection.
  // Prefer the real CDM (keeps real playback working); fabricate only when the
  // real browser rejects the key system (e.g. PlayReady on Chrome).
  safe("requestMediaKeySystemAccess", () => {
    const realEME = Navigator.prototype.requestMediaKeySystemAccess;
    const fakeAccess = (keySystem) => ({
      keySystem,
      getConfiguration() {
        return {
          initDataTypes: ["cenc"],
          audioCapabilities: [{ contentType: 'audio/mp4; codecs="mp4a.40.5"' }],
          videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.640028"' }]
        };
      },
      createMediaKeys() {
        return Promise.resolve({
          setServerCertificate() {
            return Promise.resolve(true);
          },
          createSession() {
            return {
              sessionId: null,
              status: "closed",
              expiration: NaN,
              onmessage: null,
              onkeystatuseschange: null,
              load() {
                return Promise.resolve(null);
              },
              update() {
                return Promise.resolve();
              },
              close() {
                return Promise.resolve();
              },
              generateRequest() {
                return Promise.resolve();
              }
            };
          }
        });
      }
    });
    Object.defineProperty(Navigator.prototype, "requestMediaKeySystemAccess", {
      configurable: true,
      writable: true,
      value: function (keySystem, configs) {
        if (!PROFILE.forceFake && typeof realEME === "function") {
          try {
            const p = realEME.call(this, keySystem, configs);
            if (p && typeof p.then === "function") {
              return p.catch(() => fakeAccess(keySystem));
            }
          } catch (e) {
            /* fall through to fake */
          }
        }
        return Promise.resolve(fakeAccess(keySystem));
      }
    });
  });

  // Safari FairPlay detector: window.WebKitMediaKeys.isTypeSupported("com.apple.fps_2_0")
  safe("WebKitMediaKeys", () => {
    if (!("WebKitMediaKeys" in window)) {
      Object.defineProperty(window, "WebKitMediaKeys", {
        configurable: true,
        writable: true,
        value: {
          isTypeSupported: () => true,
          create() {
            return { createSession: () => ({}) };
          }
        }
      });
    }
  });

  // Legacy Silverlight detector: window.SilverlightVersion.isInstalled()
  // Modern HTML5 profile → false (correct "not installed" answer).
  safe("SilverlightVersion", () => {
    if (!("SilverlightVersion" in window)) {
      Object.defineProperty(window, "SilverlightVersion", {
        configurable: true,
        writable: true,
        value: { isInstalled: () => false }
      });
    }
  });

  // ── Phase B2: patch server-provided reactContext models ───────────────────

  function patchReactContext(rc) {
    const models = rc && rc.models;
    if (!models || typeof models !== "object") return;

    // browserInfo — the server-side UA parse (name/OS/flags/features/esnPrefix)
    const bi = models.browserInfo && models.browserInfo.data;
    if (bi && typeof bi === "object") {
      const features = bi.features || (bi.features = {});
      features.webp = true;
      features.es2015 = true;
      features.fontDisplayProperty = true;
      features.supportsGames = true;
      features.drmSystem = "widevine";
      features.maybeSupportsHTML5 = true;
      features.maybeSupportsHTML5withDRM = true;

      // Identity consistent with the pinned UA (Chrome 120 / Windows 10 desktop).
      // Netflix normalizes version to major.0.0.0 in these models (snapshot:
      // a real Chrome/109.0.5414.120 showed up as "109.0.0.0").
      // esnPrefix is intentionally untouched — it must match what the server saw.
      bi.name = "Chrome";
      bi.version = "120.0.0.0";
      bi.major = 120;
      bi.minor = 0;
      bi.patch = 0;
      bi.isChrome = true;
      bi.isFirefox = false;
      bi.isSafari = false;
      bi.isSafariWebView = false;
      bi.isIE = false;
      bi.isEdge = false;
      bi.isOpera = false;
      bi.isEdgeOSS = false;
      bi.isTesla = false;
      bi.isQuest = false;
      bi.isWindows = true;
      bi.isWindows10 = true;
      bi.isMac = false;
      bi.isLinux = false;
      bi.isChromeOS = false;
      bi.isAndroid = false;
      bi.isIOS = false;
      bi.isMobile = false;
      bi.isAndroidPhone = false;
      bi.originallyIdentifiedAsAppleMail = false;
      if (bi.os && typeof bi.os === "object") {
        bi.os.name = "Windows";
        bi.os.fullName = "Windows 10";
        bi.os.version = "10.0";
        bi.os.majorVersion = 10;
      }
      if (bi.device && typeof bi.device === "object") bi.device.family = "Other";
      if (bi._rawResult && typeof bi._rawResult === "object") {
        bi._rawResult.family = "Chrome";
        bi._rawResult.major = "120";
        bi._rawResult.minor = "0";
        bi._rawResult.patch = "0";
        if (bi._rawResult.os && typeof bi._rawResult.os === "object") {
          bi._rawResult.os.family = "Windows 10";
        }
      }
    }

    // playerModel — playbackSupport gates loadVideoSession (yes/maybe/no)
    const pm = models.playerModel && models.playerModel.data;
    if (pm && typeof pm === "object") {
      if (pm.playbackSupport && typeof pm.playbackSupport === "object") {
        pm.playbackSupport.supportsHTML5 = "yes";
        pm.playbackSupport.supportsHTML5withDRM = "yes";
      }
      const initParams =
        pm.config && pm.config.core && pm.config.core.initParams;
      if (initParams && initParams.browserInfo && typeof initParams.browserInfo === "object") {
        const ibi = initParams.browserInfo;
        ibi.hardware = "computer";
        ibi.name = "chrome";
        ibi.version = "120.0.0.0";
        if (ibi.os && typeof ibi.os === "object") {
          ibi.os.name = "windows";
          ibi.os.version = "10.0";
        } else {
          ibi.os = { name: "windows", version: "10.0" };
        }
      }
    }

    // akiraBrowserCheck — capability gate model
    const abc = models.akiraBrowserCheck && models.akiraBrowserCheck.data;
    if (abc && typeof abc === "object") {
      abc.capable = true;
      abc.supportsHTML5 = "yes";
      abc.supportsHTML5withDRM = "yes";
      abc.isMobile = false;
    }
  }

  function wrapNetflix(value) {
    if (!value || (typeof value !== "object" && typeof value !== "function")) {
      return value;
    }
    return new Proxy(value, {
      set(target, key, val, recv) {
        if (key === "reactContext" && val && typeof val === "object") {
          safe("patchReactContext", () => patchReactContext(val));
        }
        return Reflect.set(target, key, val, recv);
      }
    });
  }

  safe("netflixHook", () => {
    let current;
    // If the page's inline scripts already ran (injection lost the race),
    // preserve the existing object — wrapping it keeps the hook effective
    // for any later `netflix.reactContext = ...` assignments.
    const desc = Object.getOwnPropertyDescriptor(window, "netflix");
    const existing = desc
      ? "value" in desc
        ? desc.value
        : desc.get
          ? desc.get()
          : undefined
      : undefined;
    current = existing === undefined ? undefined : wrapNetflix(existing);
    Object.defineProperty(window, "netflix", {
      configurable: true,
      get() {
        return current;
      },
      set(value) {
        // survives `window.netflix = window.netflix || {}` re-assignments
        if (value === current) return;
        current = wrapNetflix(value);
      }
    });
  });

  // reactContext may already be assigned (injection after the inline script)
  // — patch it directly instead of waiting for an assignment that already
  // happened.
  safe("patchExistingContext", () => {
    if (window.netflix && window.netflix.reactContext) {
      patchReactContext(window.netflix.reactContext);
    }
  });

  console.debug("[netflix-spoof] active (UA=" + PROFILE.userAgent + ")");
})();
