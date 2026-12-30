# Privacy Policy — domveil

**Effective Date:** December 30, 2026  
**Repository:** https://github.com/BanmiCS/domveil  
**License:** MIT

## Summary

**domveil collects, transmits, sells, and shares zero user data.** All DOM inspection, hidden-text stripping, and tainted-origin tracking run 100% locally inside your Chrome browser with no network calls, no analytics, and no remote servers.

## What domveil Processes Locally

To protect AI browser agents and users from hidden prompt injections, the domveil Chrome extension processes the following data **strictly in memory or in local Chrome storage on your device**:

1. **Page DOM Content (In-Memory Only):**
   - At `document_start` across `http://` and `https://` frames, domveil inspects computed visibility styles, Shadow DOM roots, ARIA attributes, the text of hidden form fields and copy buttons, HTML comments, and invisible Unicode characters to strip hidden prompt-injection payloads.
   - Stripped text is held only in that tab's in-page memory while the page remains open, so that it can be restored if an element becomes visible or you switch protection off. It never leaves the page, and it is cleared with the page when the tab navigates away or closes (Chrome may keep a page you just left in memory for a short time so that the Back button is instant). Only aggregated per-frame category counts (e.g., `Zero-size font: 1`) and scan duration in milliseconds are passed to the extension's background service worker to update the toolbar badge and popup.
2. **Cookie Metadata Flag (`httpOnly` Only):**
   - domveil calls `chrome.cookies.getAll({ url })` solely to check whether the visited origin has at least one cookie with `httpOnly === true`, indicating an authenticated ("tainted") session.
   - domveil **never reads, inspects, logs, stores, or transmits cookie names or cookie values**.
3. **Local Browser Storage (`chrome.storage.local` and `chrome.storage.session`):**
   - `chrome.storage.local` stores only your per-origin on/off toggle (`Protect this site`).
   - `chrome.storage.session` stores transient per-tab threat category counts, scan latency, and the list of tainted origin hostnames for the current browser session. Session data is automatically cleared when tabs close or Chrome exits.

## What domveil Does NOT Do

- **No outbound network requests:** The extension contains no telemetry, crash reporting, analytics, ad SDKs, or remote API calls.
- **No LLM / AI cloud calls:** All detection is deterministic and runs locally in bundled JavaScript.
- **No browsing history collection:** Your browsing history and page contents are never collected or transmitted. The only site-specific data saved to disk is the origin (for example, `https://example.com`) of each site where you explicitly switch protection off. It is kept in `chrome.storage.local` on your device and removed when you switch protection back on. The tainted origins listed above are held in memory only, for the current browser session.
- **No third-party data sharing:** Because no data is collected, none can ever be sold, shared, or transferred.

## Verification & Open Source

domveil is MIT-licensed open-source software. Anyone can inspect the complete extension source code (`packages/extension` and `packages/core`) at https://github.com/BanmiCS/domveil.

## Contact

For privacy or security questions, open an issue on the project repository: https://github.com/BanmiCS/domveil/issues.
