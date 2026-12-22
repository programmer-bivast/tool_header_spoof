// Runs in the ISOLATED world at document_start (works on Chrome 109+, no
// manifest "world" key needed). Asks the background service worker to inject
// spoof.js into the page's MAIN world via chrome.scripting — browser-injected
// scripts bypass page CSP (no DOM <script> tags, so `script-src 'self'`
// cannot block them).
try {
  chrome.runtime.sendMessage({ type: "netflix-spoof-inject" }, () => {
    void chrome.runtime.lastError; // swallow "no receiver" during install races
  });
} catch (e) {
  console.debug("[netflix-spoof] sendMessage failed:", e);
}
