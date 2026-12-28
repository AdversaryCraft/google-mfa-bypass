# google-cookie-session-replay

A proof-of-concept demonstrating cross-device Google account cookie extraction and replay over the Chrome DevTools Protocol (CDP), sustaining a live authenticated session for 2+ hours with Device Bound Session Credentials (DBSC) active.

**Full writeup:** [Google Account MFA Bypass in 2026: Cookie Replay Still Works](https://adversarycraft.com/2026/12/28/google-account-mfa-bypass-in-2026-cookie-replay-still-works/)

**For authorized security research and lab use only.**

---

## Background

Chrome 127 introduced App-Bound Encryption (ABE) to stop disk-based cookie theft, and Chrome 136 blocked `--remote-debugging-port` on the default profile. DBSC binds session cookies to a TPM-held device key so off-device replay fails the refresh signature check.

None of these controls protect a running browser from a local CDP client. Launching Chrome with a fresh `--user-data-dir` and `--remote-debugging-port=9222` exposes an unauthenticated loopback listener on `127.0.0.1:9222`. CDP returns decrypted cookie values straight from memory. Replaying that jar into a fresh Edge profile on another machine and IP bypasses DBSC in-place: the TPM refresh fails, but the remaining cookies stay valid as bearer credentials until natural expiry.

---

## What It Does

- **`dump_cookies.cpp`** — Launches Chrome with a fresh profile and debug port, waits for manual sign-in, merges `Network.getAllCookies` + `Storage.getCookies`, filters Google/YouTube domains, classifies tiers (critical/important/useful/noise), and writes a JSON dump.
- **`inject_cookies_edge.cpp`** — Launches Edge with a fresh profile and debug port, sanitizes cookies (`__Host-`/`__Secure-` handling, strips `_tier` fields), injects via `Network.setCookies` with per-cookie and URL-variant fallback, and verifies the resulting jar contents.

---

## Supported Data

| Tier | Purpose | Cookies |
|------|---------|---------|
| 1 — CRITICAL | Session-defining; login works with these alone | `SID`, `HSID`, `SSID`, `APISID`, `SAPISID`, `__Secure-1PSID`, `__Secure-3PSID`, `__Secure-1PSIDTS`, `__Secure-3PSIDTS`, `__Secure-1PSIDCC`, `__Secure-3PSIDCC`, `__Secure-1PAPISID`, `__Secure-3PAPISID`, `SIDCC`, `LSID` |
| 2 — IMPORTANT | Account-level; useful but not sufficient | `OSID`, `__Secure-OSID`, `__Host-GAPS`, `__Host-GAPSTS`, `__Host-1PLSID`, `__Host-3PLSID`, `ACCOUNT_CHOOSER`, `__Secure-1PSIDRTS`, `__Secure-3PSIDRTS`, `SAPISIDHASH` |
| 3 — USEFUL | Fingerprinting / misc | `NID`, `AEC`, `SNID`, `DV`, `OTZ`, `COMPASS`, `SEARCH_SAMESITE`, `__Secure-STRP` |
| 4 — NOISE | Everything else | Any other Google/YouTube cookie |


---

## Build

**Prerequisites:** Visual Studio 2022 with the Desktop development with C++ workload, plus [nlohmann/json](https://github.com/nlohmann/json) (`json.hpp` placed under `include/nlohmann/`).

Open the **x64 Native Tools Command Prompt for VS 2022** and run:

```cmd
:: Extraction tool (Chrome)
cl /nologo /EHsc /std:c++17 /O2 /MT /W3 /D_UNICODE /DUNICODE ^
   /I include ^
   dump_cookies.cpp ^
   /Fe:dump_cookies.exe ^
   /link /SUBSYSTEM:CONSOLE winhttp.lib

:: Replay tool (Edge)
cl /nologo /EHsc /std:c++17 /O2 /MT /W3 /D_UNICODE /DUNICODE ^
   /I include ^
   inject_cookies_edge.cpp ^
   /Fe:inject_cookies_edge.exe ^
   /link /SUBSYSTEM:CONSOLE winhttp.lib crypt32.lib
```

Default browser paths (adjust in config constants at top of each file if needed):
- Chrome: `C:\Program Files\Google\Chrome\Application\chrome.exe`
- Edge: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`

---

## Usage

### Extraction (Machine A)

```cmd
dump_cookies.exe [--min-tier N] [--tiers 1,2] [--split]
```

1. Terminates any running `chrome.exe` process.
2. Launches Chrome with `--remote-debugging-port=9222 --user-data-dir=C:\Temp\Chrome_CDP_Profile_Tier`.
3. Prompts `[!] log in to Google in the Chrome window` — sign in manually.
4. Press ENTER when signed in.
5. Connects to the first `page` target over CDP WebSocket, merges `Network.getAllCookies` + `Storage.getCookies`, filters to `google.` / `youtube.`, tags `_tier` / `_tier_name`.
6. Writes `Stolen_YouTube_Cookies_Tier.json` (rename to `Stolen_Google_Cookies_Tier.json` if matching the replay default).

Flags:
- `--min-tier N` — keep tiers 1..N (default `4` = all tiers)
- `--tiers 1,2` — keep exactly these tiers (overrides `--min-tier`)
- `--split` — additionally write `cookies_tier1_critical.json` through `cookies_tier4_noise.json`

### Replay (Machine B)

```cmd
inject_cookies_edge.exe [cookie_file.json] [--min-tier N] [--tiers 1,2,3]
```

1. Loads `Stolen_Google_Cookies_Tier.json` (or the path passed as the first non-flag argument).
2. Re-filters by tier, sanitizes fields for CDP (`__Host-` domain/path/secure rules, `__Secure-` secure flag, `partitionKey` passthrough, strips `_tier` / `_tier_name`).
3. Kills Edge helpers (`msedge.exe`, `msedgewebview2.exe`, `msedge_proxy.exe`, `msedge_shutdown_helper.exe`, `MicrosoftEdgeUpdate.exe`) and wipes `C:\Temp\Edge_CDP_Inject`.
4. Launches Edge with `--remote-debugging-port=9222 --user-data-dir=C:\Temp\Edge_CDP_Inject`.
5. Navigates to `https://www.google.com` to establish cookie context.
6. Injects cookies via `Network.setCookies` (batch → per-cookie → URL-variant fallback).
7. Reads back the jar via `Network.getAllCookies` and reports total and critical counts.

Flags:
- `--min-tier N` — keep tiers 1..N (default `4` = all tiers)
- `--tiers 1,2` — keep exactly these tiers (overrides `--min-tier`)

---

## Common Errors

| Symptom | Meaning | Fix |
|---------|---------|-----|
| `[-] chrome won't start` | Wrong Chrome path or locked profile dir | Check `CHROME_PATH`; kill existing `chrome.exe` |
| `[-] chrome CDP not ready` | Port 9222 not bound after 20s | Check `netstat -ano \| findstr 9222`; ensure no other process uses 9222 |
| `[-] no page tab` | `/json` returned no `type: page` targets | Open a tab in the Chrome window before pressing ENTER |
| `[-] WS connect failed` | WebSocket upgrade failed (status != 101) | Ensure browser is still running; close other CDP clients |
| `[-] CDP never came up` | Edge CDP timeout (30s) | Kill lingering Edge helpers (`msedgewebview2`, `msedge_proxy`) and retry |
| `[!] failed: <domain> <name>` | Single cookie rejected by `Network.setCookies` | Handled by per-cookie / URL-variant fallback; check domain formatting |

---

## Testing

Verified against **Chrome 159.0.8154.113** (extraction) and **Edge 159.0.4402.55 on Windows 11** (replay), with **TPM present and DBSC active** on the source browser.

| Stage | Result |
|-------|--------|
| Dump — `getAllCookies=65 getCookies=65 merged=65` | ✅ |
| Dump — 65 kept, 38 tier-1 critical | ✅ |
| Replay — `batch inject: 65 cookies` → per-cookie fallback (1 failed: `__Host-` variant) | ✅ |
| Replay — `64/65 ok`, `jar has 87 cookies`, `critical in jar: 39` | ✅ |
| Cross-device session — Gmail + wider Google account loaded, no MFA prompt | ✅ |
| Session lifetime | **2 hours minimum** (3+ hrs on wider Google account) |
| DBSC off-device refresh failed as designed, but session ran to natural expiry | ✅ |

---

## Detection

Indicators defenders can look for:

- Browser process with both `--remote-debugging-port` and a non-standard `--user-data-dir` on the command line
- Loopback listener on the debug port (`netstat -ano | findstr 9222`)
- A non-browser process connecting to that loopback port (not necessarily a child of the browser)
- Sysmon Event ID 3 showing the connection, correlated with browser-control activity (navigations, cookie reads, title changes)

**EDR generally does not flag this.** Remote debugging over loopback is how Selenium, Playwright, and DevTools themselves work. The signal is the correlation: script spawns browser → second process connects seconds later → cookie-level CDP calls (`Network.getAllCookies`, `Storage.getCookies`, `Network.setCookies`). None of these alone is damning; together they are a clean signature.

---

## Limitations

- Both tools target fresh profiles; dumping an existing default-profile session requires in-process injection (`StartRemoteDebuggingServer`) or a profile copy (snapshot, not live session)
- Replay relies on Edge (or Chrome with a non-standard `--user-data-dir`) due to Chrome 136's default-profile restriction
- `__Host-` cookie variant occasionally fails batch inject; handled by per-cookie fallback
- `partitionKey` is preserved during dump, but Chromium's `Network.setCookies` behavior with CHIPS partitioned cookies is inconsistent
- Requires a local foothold on the target machine to launch the browser with the debug flag

---

## Repository Structure

```text
cdp-cookie-replay/
├── README.md
├── LICENSE
├── .gitignore
├── include/
│   └── nlohmann/
│       └── json.hpp
├── dump_cookies.cpp
└── inject_cookies_edge.cpp
```

---

## Ethics

This tool is published for defensive research, detection engineering, and security education.

The technique itself is public. The purpose of this repository is to document how the CDP attack surface interacts with ABE and DBSC so that detection engineers can build rules against it, security teams can assess whether their EDR catches it, and users understand why disk-encryption and device-binding controls, as implemented, do not protect a live browser runtime.

Running this tool against accounts or machines you do not own is a criminal offense in most jurisdictions. The author does not condone, support, or assist with unauthorized use.
