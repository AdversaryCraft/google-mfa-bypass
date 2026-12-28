// dump_cookies.cpp - pull Google/YouTube cookies from Chrome over CDP, with tier filtering
//
// usage: dump_cookies.exe [--min-tier N] [--tiers 1,2,3] [--split]
//
// build: cl /EHsc /std:c++17 /I include dump_cookies.cpp /link winhttp.lib
// deps:  nlohmann/json (json.hpp) - https://github.com/nlohmann/json

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>

#include <nlohmann/json.hpp>

#include <string>
#include <vector>
#include <map>
#include <set>
#include <iostream>
#include <fstream>
#include <sstream>
#include <chrono>
#include <thread>
#include <algorithm>
#include <cctype>
#include <cstdio>

#pragma comment(lib, "winhttp.lib")

using json = nlohmann::json;

// -- config --------------------------------------------------------------

static const wchar_t* CHROME_PATH  = L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
static const wchar_t* DUMP_PROFILE = L"C:\\Temp\\Chrome_CDP_Profile_Tier";
static const wchar_t* COOKIE_FILE  = L"Stolen_Google_Cookies_Tier.json";
static const int      DEBUG_PORT   = 9222;

// -- tiers ---------------------------------------------------------------
// 1 = session-defining, login works with these alone
// 2 = account-level. not sufficient on their own but needed alongside tier 1
// 3 = misc fingerprinting bits
// 4 = the rest, don't care about these

static const std::set<std::string> TIER1_CRITICAL = {
    "SID", "HSID", "SSID", "APISID", "SAPISID",
    "__Secure-1PSID",    "__Secure-3PSID",
    "__Secure-1PSIDTS",  "__Secure-3PSIDTS",
    "__Secure-1PSIDCC",  "__Secure-3PSIDCC",
    "__Secure-1PAPISID", "__Secure-3PAPISID",
    "SIDCC", "LSID",
};

// OSID and __Host-*LSID only show up via storage.getCookies
static const std::set<std::string> TIER2_IMPORTANT = {
    "OSID", "__Secure-OSID",
    "__Host-GAPS", "__Host-GAPSTS",
    "__Host-1PLSID", "__Host-3PLSID",
    "ACCOUNT_CHOOSER",
    "__Secure-1PSIDRTS", "__Secure-3PSIDRTS",
    "SAPISIDHASH",
};

static const std::set<std::string> TIER3_USEFUL = {
    "NID", "AEC", "SNID", "DV", "OTZ", "COMPASS",
    "SEARCH_SAMESITE", "__Secure-STRP",
};

static int tier_of(const std::string& name) {
    if (TIER1_CRITICAL.count(name)) return 1;
    if (TIER2_IMPORTANT.count(name)) return 2;
    if (TIER3_USEFUL.count(name)) return 3;
    return 4;
}

static const char* tier_name(int t) {
    switch (t) {
        case 1: return "CRITICAL";
        case 2: return "IMPORTANT";
        case 3: return "USEFUL";
        default: return "NOISE";
    }
}

static std::string to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(),
                                nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(),
                        &out[0], n, nullptr, nullptr);
    return out;
}

// -- process management -------------------------------------------------

static void kill_chrome() {
    wchar_t cmd[] = L"cmd.exe /c taskkill /F /IM chrome.exe /T >nul 2>&1";
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    std::this_thread::sleep_for(std::chrono::seconds(2)); // profile lock release
}

static bool launch_chrome(const std::wstring& profile, int port) {
    std::wstring cmd = L"\"" + std::wstring(CHROME_PATH) + L"\"";
    cmd += L" --remote-debugging-port=" + std::to_wstring(port);
    cmd += L" --user-data-dir=\"" + profile + L"\"";
    cmd += L" --no-first-run --no-default-browser-check";
    cmd += L" --remote-allow-origins=*";
    cmd += L" --disable-features=ChromeWhatsNewUI";

    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &pi))
        return false;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return true;
}

// -- http / cdp transport -----------------------------------------------

static HINTERNET g_http = nullptr;

static bool http_init() {
    g_http = WinHttpOpen(L"CDP-CookieDump/1.0",
                         WINHTTP_ACCESS_TYPE_NO_PROXY,
                         WINHTTP_NO_PROXY_NAME,
                         WINHTTP_NO_PROXY_BYPASS, 0);
    if (!g_http) return false;
    WinHttpSetTimeouts(g_http, 500, 500, 10000, 10000);
    return true;
}

static std::string http_get(const std::wstring& host, int port, const std::wstring& path) {
    HINTERNET hc = WinHttpConnect(g_http, host.c_str(), port, 0);
    if (!hc) return {};

    HINTERNET hr = WinHttpOpenRequest(hc, L"GET", path.c_str(), nullptr,
                                      WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hr) { WinHttpCloseHandle(hc); return {}; }

    std::string body;
    if (WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                           WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hr, nullptr)) {
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hr, &avail) && avail > 0) {
            std::vector<char> buf(avail);
            DWORD read = 0;
            if (WinHttpReadData(hr, buf.data(), avail, &read) && read)
                body.append(buf.data(), read);
        }
    }

    WinHttpCloseHandle(hr);
    WinHttpCloseHandle(hc);
    return body;
}

static bool wait_for_cdp(int port, int timeout_s = 20) {
    for (int i = 0; i < timeout_s; ++i) {
        if (!http_get(L"127.0.0.1", port, L"/json/version").empty())
            return true;
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    return false;
}

// -- websocket ----------------------------------------------------------
// WinHttpWebSocketCompleteUpgrade takes ownership of the connection -
// close the request handle after, keep the ws handle.

struct ws_conn {
    HINTERNET hc = nullptr;
    HINTERNET hws = nullptr;
    ~ws_conn() {
        if (hws) WinHttpCloseHandle(hws);
        if (hc)  WinHttpCloseHandle(hc);
    }
};

static bool ws_connect(ws_conn& c, const std::wstring& path) {
    c.hc = WinHttpConnect(g_http, L"127.0.0.1", DEBUG_PORT, 0);
    if (!c.hc) return false;

    HINTERNET hr = WinHttpOpenRequest(c.hc, L"GET", path.c_str(), nullptr,
                                      WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hr) return false;

    if (!WinHttpSetOption(hr, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
        WinHttpCloseHandle(hr);
        return false;
    }

    if (!WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hr, nullptr)) {
        WinHttpCloseHandle(hr);
        return false;
    }

    DWORD status = 0, sz = sizeof(status);
    WinHttpQueryHeaders(hr,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        nullptr, &status, &sz, nullptr);
    if (status != 101) {
        WinHttpCloseHandle(hr);
        return false;
    }

    c.hws = WinHttpWebSocketCompleteUpgrade(hr, 0);
    WinHttpCloseHandle(hr);
    return c.hws != nullptr;
}

static bool ws_send(HINTERNET hws, const std::string& s) {
    return WinHttpWebSocketSend(hws,
        WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
        (PVOID)s.data(), (DWORD)s.size()) == ERROR_SUCCESS;
}

// winhttp handles ping/pong internally - only message/fragment/close reach here
static std::string ws_recv(HINTERNET hws, int timeout_ms = 15000) {
    std::string acc;
    ULONGLONG t0 = GetTickCount64();

    while ((int)(GetTickCount64() - t0) < timeout_ms) {
        std::vector<char> buf(1024 * 1024);
        DWORD read = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE;

        DWORD err = WinHttpWebSocketReceive(hws, buf.data(), (DWORD)buf.size(),
                                            &read, &type);
        if (err != ERROR_SUCCESS) return {};

        switch (type) {
            case WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE:
                acc.append(buf.data(), read);
                return acc;
            case WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE:
                acc.append(buf.data(), read);
                continue;
            case WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE:
                return acc;
            default:
                continue;
        }
    }
    return {};
}

static int g_id = 0;

// match response to command by id - ignore events in between
static std::string cdp(HINTERNET hws, const std::string& method,
                       const std::string& params = "") {
    int mid = ++g_id;
    std::string msg = "{\"id\":" + std::to_string(mid) +
                      ",\"method\":\"" + method + "\"";
    if (!params.empty()) msg += ",\"params\":" + params;
    msg += "}";

    if (!ws_send(hws, msg)) return {};

    for (int i = 0; i < 100; ++i) {
        std::string r = ws_recv(hws);
        if (r.empty()) return {};
        try {
            auto j = json::parse(r);
            if (j.value("id", -1) == mid) return r;
        } catch (...) {}
    }
    return {};
}

static std::vector<json> dump_all(HINTERNET hws) {
    cdp(hws, "Network.enable");
    std::this_thread::sleep_for(std::chrono::milliseconds(500)); // else races enable

    std::string r_net = cdp(hws, "Network.getAllCookies");
    std::string r_sto = cdp(hws, "Storage.getCookies");

    std::vector<json> net, sto;

    auto pull = [](const std::string& r, std::vector<json>& dst) {
        if (r.empty()) return;
        try {
            auto j = json::parse(r);
            if (j.contains("result") && j["result"].contains("cookies"))
                for (auto& c : j["result"]["cookies"]) dst.push_back(c);
        } catch (std::exception& e) {
            std::cout << "  parse err: " << e.what() << "\n";
        }
    };
    pull(r_net, net);
    pull(r_sto, sto);

    std::cout << "  getAllCookies=" << net.size()
              << " getCookies=" << sto.size() << "\n";

    // partitionKey in the key or CHIPS cookies get dropped
    std::map<std::string, json> merged;
    auto key_of = [](const json& c) -> std::string {
        std::string k = c.value("domain", "") + "|" +
                        c.value("name", "") + "|" +
                        c.value("path", "/") + "|";
        if (c.contains("partitionKey") && !c["partitionKey"].is_null())
            k += c["partitionKey"].dump();
        return k;
    };

    for (auto& c : net) merged[key_of(c)] = c;
    for (auto& c : sto) {
        auto k = key_of(c);
        if (merged.find(k) == merged.end()) merged[k] = c;
    }

    std::cout << "  merged=" << merged.size() << "\n";

    std::vector<json> out;
    out.reserve(merged.size());
    for (auto& kv : merged) out.push_back(kv.second);
    return out;
}

// -- tier output --------------------------------------------------------

static void print_tier_breakdown(const std::vector<json>& ours) {
    int t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    for (auto& c : ours) {
        switch (tier_of(c.value("name", ""))) {
            case 1: ++t1; break;
            case 2: ++t2; break;
            case 3: ++t3; break;
            default: ++t4; break;
        }
    }
    std::printf("  tier breakdown:\n");
    std::printf("    TIER 1 CRITICAL  : %3d cookies\n", t1);
    std::printf("    TIER 2 IMPORTANT : %3d cookies\n", t2);
    std::printf("    TIER 3 USEFUL    : %3d cookies\n", t3);
    std::printf("    TIER 4 NOISE     : %3d cookies\n", t4);
}

static void print_by_tier(const std::vector<json>& ours, int tier) {
    int count = 0;
    for (auto& c : ours) {
        if (tier_of(c.value("name", "")) != tier) continue;
        if (count == 0) std::printf("  TIER %d (%s):\n", tier, tier_name(tier));
        ++count;
        std::string v = c.value("value", "");
        std::string shown = v.size() > 20 ? v.substr(0, 20) + "..." : v;
        std::printf("    %-25s %-25s = %s\n",
                    c.value("domain", "").c_str(),
                    c.value("name", "").c_str(),
                    shown.c_str());
    }
    if (count == 0) std::printf("  TIER %d (%s): (none)\n", tier, tier_name(tier));
}

// -- main ---------------------------------------------------------------

int main(int argc, char** argv) {
    int  min_tier       = 4;
    bool explicit_tiers = false;
    std::set<int> tiers_set;
    bool split_files    = false;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--min-tier" && i + 1 < argc) {
            try { min_tier = std::stoi(argv[++i]); }
            catch (...) { std::cout << "[-] bad --min-tier value\n"; return 1; }
        } else if (a == "--tiers" && i + 1 < argc) {
            explicit_tiers = true;
            std::string spec = argv[++i];
            std::stringstream ss(spec);
            std::string tok;
            while (std::getline(ss, tok, ',')) {
                try { tiers_set.insert(std::stoi(tok)); }
                catch (...) { std::cout << "[-] bad --tiers value\n"; return 1; }
            }
        } else if (a == "--split") {
            split_files = true;
        }
    }

    auto keep_tier = [&](int t) {
        if (explicit_tiers) return tiers_set.count(t) > 0;
        return t <= min_tier;
    };

    std::cout << "=== cookie dump ===\n";
    if (explicit_tiers) {
        std::cout << "    filter: tiers {";
        for (int t : tiers_set) std::cout << t << " ";
        std::cout << "}\n";
    } else if (min_tier < 4) {
        std::cout << "    filter: tier <= " << min_tier << "\n";
    } else {
        std::cout << "    filter: all tiers (1-4)\n";
    }

    if (!http_init()) { std::cout << "[-] WinHTTP init failed\n"; return 1; }

    kill_chrome();
    if (!launch_chrome(DUMP_PROFILE, DEBUG_PORT)) {
        std::cout << "[-] chrome won't start\n";
        return 1;
    }
    if (!wait_for_cdp(DEBUG_PORT)) {
        std::cout << "[-] chrome CDP not ready\n";
        return 1;
    }

    std::cout << "[!] log in to Google in the Chrome window\n";
    std::cout << "[*] ENTER when signed in... " << std::flush;
    std::string line;
    std::getline(std::cin, line);

    std::string tabs = http_get(L"127.0.0.1", DEBUG_PORT, L"/json");
    if (tabs.empty()) { std::cout << "[-] no /json\n"; return 1; }

    std::wstring ws_url;
    try {
        for (auto& t : json::parse(tabs)) {
            if (t.value("type", "") == "page") {
                auto u = t.value("webSocketDebuggerUrl", "");
                if (!u.empty()) { ws_url.assign(u.begin(), u.end()); break; }
            }
        }
    } catch (std::exception& e) {
        std::cout << "[-] /json parse: " << e.what() << "\n";
        return 1;
    }
    if (ws_url.empty()) { std::cout << "[-] no page tab\n"; return 1; }

    // winhttp needs just the path - host+port go via WinHttpConnect
    std::wstring ws_path;
    auto sep = ws_url.find(L"://");
    if (sep != std::wstring::npos) {
        auto p = ws_url.find(L"/", sep + 3);
        if (p != std::wstring::npos) ws_path = ws_url.substr(p);
    }
    if (ws_path.empty()) { std::cout << "[-] bad WS url\n"; return 1; }

    std::cout << "[*] connecting WS: " << to_utf8(ws_path) << "\n";

    ws_conn c;
    if (!ws_connect(c, ws_path)) {
        std::cout << "[-] WS connect failed\n";
        return 1;
    }

    auto cookies = dump_all(c.hws);
    WinHttpWebSocketClose(c.hws, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);

    std::vector<json> ours;
    for (auto& ck : cookies) {
        std::string dom = ck.value("domain", "");
        std::transform(dom.begin(), dom.end(), dom.begin(),
                       [](unsigned char x){ return (char)std::tolower(x); });

        // google/youtube only - everything else is sign-in-flow noise
        if (dom.find("google.") == std::string::npos &&
            dom.find("youtube.") == std::string::npos)
            continue;

        int t = tier_of(ck.value("name", ""));
        if (!keep_tier(t)) continue;

        ck["_tier"] = t;
        ck["_tier_name"] = tier_name(t);
        ours.push_back(ck);
    }

    std::cout << "[*] kept " << ours.size() << "/" << cookies.size() << "\n";
    print_tier_breakdown(ours);

    std::ofstream f(COOKIE_FILE);
    f << json(ours).dump(2);
    f.close();
    std::cout << "[+] " << to_utf8(COOKIE_FILE) << "\n";

    if (split_files) {
        std::cout << "\n[*] writing tier-split files:\n";
        std::map<int, std::vector<json>> by_tier;
        for (auto& ck : ours) by_tier[tier_of(ck.value("name", ""))].push_back(ck);

        const std::map<int, const wchar_t*> names = {
            {1, L"cookies_tier1_critical.json"},
            {2, L"cookies_tier2_important.json"},
            {3, L"cookies_tier3_useful.json"},
            {4, L"cookies_tier4_noise.json"},
        };
        for (auto& kv : names) {
            auto& v = by_tier[kv.first];
            if (v.empty()) continue;
            std::ofstream sf(kv.second);
            sf << json(v).dump(2);
            sf.close();
            std::cout << "    " << to_utf8(kv.second) << " (" << v.size() << " cookies)\n";
        }
    }

    std::cout << "\n[*] per-tier detail:\n";
    for (int t = 1; t <= 4; ++t) {
        print_by_tier(ours, t);
    }

    std::map<std::string, int> tally;
    for (auto& ck : ours) tally[ck.value("domain", "")]++;

    std::vector<std::pair<std::string,int>> v(tally.begin(), tally.end());
    std::sort(v.begin(), v.end(),
              [](auto& a, auto& b){ return a.second > b.second; });
    std::cout << "\n[*] top domains:\n";
    for (size_t i = 0; i < std::min<size_t>(20, v.size()); ++i)
        std::printf("    %-45s %4d\n", v[i].first.c_str(), v[i].second);

    int crit = 0;
    for (auto& ck : ours)
        if (tier_of(ck.value("name", "")) == 1) ++crit;

    std::printf("\ncritical=%d\n", crit);

    if (g_http) WinHttpCloseHandle(g_http);
    return crit > 0 ? 0 : 1;
}
