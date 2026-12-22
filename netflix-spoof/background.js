// Background service worker — CSP-safe MAIN-world injection for Chrome 109+.
//
// Two mechanisms, both browser-injected (NOT DOM <script> tags), so page CSP
// like `script-src 'self'` cannot block them:
//   1. A persistent MAIN-world content script registered at document_start
//      (wins the race against the page's inline scripts).
//   2. A one-shot chrome.scripting.executeScript fallback for the current
//      navigation (covers the first load after install; spoof.js is
//      idempotent, so a double injection is a no-op).
const SCRIPT_ID = "netflix-spoof-main";
const MATCHES = ["https://*.netflix.com/*"];

async function ensureRegistered() {
  try {
    const existing = await chrome.scripting.getRegisteredContentScripts({
      ids: [SCRIPT_ID]
    });
    if (existing.length === 0) {
      await chrome.scripting.registerContentScripts([
        {
          id: SCRIPT_ID,
          js: ["spoof.js"],
          matches: MATCHES,
          runAt: "document_start",
          world: "MAIN",
          persist: true
        }
      ]);
    }
  } catch (e) {
    console.debug("[netflix-spoof] register failed:", e);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  ensureRegistered();
});
chrome.runtime.onStartup.addListener(() => {
  ensureRegistered();
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.type !== "netflix-spoof-inject") return;
  (async () => {
    await ensureRegistered();
    if (sender.tab && sender.tab.id != null) {
      await chrome.scripting.executeScript({
        target: { tabId: sender.tab.id },
        world: "MAIN",
        files: ["spoof.js"]
      });
    }
    sendResponse({ ok: true });
  })().catch((e) => {
    console.debug("[netflix-spoof] inject failed:", e);
    sendResponse({ ok: false, error: String(e) });
  });
  return true; // keep the channel open for the async response
});
