// plasma-tap.cpp — Plasma's ETW tap for the "gap providers".
//
// Fills the sensory slot Sysmon/WHIDS do not own: PowerShell (full ETW
// fidelity, not just channel 4104), WMI-Activity, DNS-Client, .NET Runtime
// (narrow keywords), Schannel. Built on Microsoft's krabsetw (MIT).
//
// Lake-less by construction:
//   * everything is scored in memory against a fixed rules file;
//   * only MATCHES are written (JSONL), capped by --max-matches;
//   * raw stream counts go to stderr as heartbeats and die with the process;
//   * no service, no persistence — runs on demand for --for seconds
//     (or until Ctrl+C) and exits.
//
// Matching is deterministic: provider + event id + case-insensitive
// substring on one named field (or event name when field is empty, or all
// parsed fields when field is "*"). Empty substring = match-all for that
// provider+id.
//
// Rules file format (one rule per line, 7 pipe-separated fields; lines
// starting with '#' are comments):
//   name|provider|event_id|field|substr|severity|technique
//
// Admin required to open a trace session (StartTrace); the tap reports
// failure as JSON on stdout and exits 3 rather than pretending.
//
// Build (MSVC x64):
//   cl /nologo /std:c++17 /EHsc /O2 /W3 /I <krabsetw>/krabs plasma-tap.cpp ^
//      /Fe:plasma-tap.exe tdh.lib advapi32.lib

#include "krabs.hpp"

#include <windows.h>
#include <evntrace.h>
#include <tdh.h>

#ifndef EVENT_TRACE_FLAG_NETWORK_TCPIP
#define EVENT_TRACE_FLAG_NETWORK_TCPIP 0x00010000
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <cwctype>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// provider catalog: alias -> full ETW provider name (TDH resolves the GUID)
// ---------------------------------------------------------------------------

std::wstring CanonicalProvider(const std::wstring& alias) {
    if (alias == L"powershell") return L"Microsoft-Windows-PowerShell";
    if (alias == L"wmi") return L"Microsoft-Windows-WMI-Activity";
    if (alias == L"dns") return L"Microsoft-Windows-DNS-Client";
    if (alias == L"dotnet") return L"Microsoft-Windows-DotNETRuntime";
    if (alias == L"schannel") return L"Microsoft-Windows-Schannel";
    if (alias == L"security") return L"Microsoft-Windows-Security-Auditing";  // Security channel provider per TDH
    if (alias == L"kernel-process") return L"Microsoft-Windows-Kernel-Process";
    if (alias == L"kernel-network") return L"Microsoft-Windows-Kernel-Network";
    if (alias == L"kernel-registry") return L"Microsoft-Windows-Kernel-Registry";
    if (alias == L"kernel-file") return L"Microsoft-Windows-Kernel-File";
    if (alias == L"etwti") return L"Microsoft-Windows-Threat-Intelligence";
    return alias;  // full names pass straight through
}

unsigned long long KeywordsFor(const std::wstring& canonical) {
    // .NET Runtime at "all keywords, verbose" is hundreds of events/second;
    // a narrow mask (Loader | Security) keeps it useful without a firehose.
    if (canonical == L"Microsoft-Windows-DotNETRuntime") return 0x400000000002ULL;
    // Kernel manifest providers: enable only the task keyword families the
    // tap has rules for, so thread/read/query firehoses never reach the
    // callback. Process 0x10 | Image 0x40; IPv4 0x10 | IPv6 0x20;
    // SetValueKey 0x100 | DeleteValueKey 0x200 | CreateKey 0x1000 |
    // DeleteKey 0x4000; File Create 0x80 | DeletePath 0x400 | CreateNewFile
    // 0x1000 (the actual file-creation event; event 12 fires on opens too).
    if (canonical == L"Microsoft-Windows-Kernel-Process") return 0x50ULL;
    if (canonical == L"Microsoft-Windows-Kernel-Network") return 0x30ULL;
    if (canonical == L"Microsoft-Windows-Kernel-Registry") return 0x5300ULL;
    if (canonical == L"Microsoft-Windows-Kernel-File") return 0x1480ULL;
    return 0xFFFFFFFFFFFFFFFFULL;
}

bool GuidFromName(const std::wstring& name, GUID* out) {
    ULONG size = 0;
    if (TdhEnumerateProviders(nullptr, &size) != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        return false;
    }
    std::vector<BYTE> buf(size);
    PPROVIDER_ENUMERATION_INFO info =
        reinterpret_cast<PPROVIDER_ENUMERATION_INFO>(buf.data());
    if (TdhEnumerateProviders(info, &size) != ERROR_SUCCESS) return false;
    for (ULONG i = 0; i < info->NumberOfProviders; ++i) {
        const TRACE_PROVIDER_INFO& p = info->TraceProviderInfoArray[i];
        const wchar_t* pn = reinterpret_cast<const wchar_t*>(
            reinterpret_cast<BYTE*>(info) + p.ProviderNameOffset);
        if (_wcsicmp(pn, name.c_str()) == 0) { *out = p.ProviderGuid; return true; }
    }
    return false;
}

// ---------------------------------------------------------------------------
// rules
// ---------------------------------------------------------------------------

struct Rule {
    std::wstring name;
    std::wstring provider;      // canonical full name or L"*"
    unsigned long event_id;     // 0 = any
    std::wstring field;         // L"" -> event name, L"*" -> all fields
    std::wstring needle;        // case-insensitive substring; L"" = match-all
    std::wstring severity;
    std::wstring technique;
    std::vector<std::wstring> excludes;  // optional 8th field, ';'-separated
};

std::wstring Lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), ::towlower);
    return s;
}

bool ContainsCI(const std::wstring& haystack, const std::wstring& needle) {
    if (needle.empty()) return true;
    return Lower(haystack).find(Lower(needle)) != std::wstring::npos;
}

bool Excluded(const Rule& r, const std::wstring& value) {
    for (const auto& ex : r.excludes) {
        if (!ex.empty() && ContainsCI(value, ex)) return true;
    }
    return false;
}

int SeverityRank(const std::wstring& severity) {
    std::wstring s = Lower(severity);
    if (s == L"critical") return 5;
    if (s == L"high") return 4;
    if (s == L"medium") return 3;
    if (s == L"low") return 2;
    if (s == L"info") return 1;
    return 0;
}

std::vector<std::wstring> Split(const std::wstring& line, wchar_t sep) {
    std::vector<std::wstring> parts;
    std::wstring cur;
    for (wchar_t c : line) {
        if (c == sep) { parts.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    parts.push_back(cur);
    return parts;
}

bool LoadRules(const std::string& path, std::vector<Rule>& rules, std::string* err) {
    std::ifstream in(path);
    if (!in) { *err = "cannot open rules file: " + path; return false; }
    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::wstring> t;
        // widen via narrow→wide (rules are ASCII)
        for (const auto& part : Split(std::wstring(line.begin(), line.end()), L'|')) t.push_back(part);
        if (t.size() != 7 && t.size() != 8) { *err = "rule line " + std::to_string(lineno) + ": expected 7 or 8 fields"; return false; }
        Rule r;
        r.name = t[0];
        r.provider = CanonicalProvider(Lower(t[1]));
        r.event_id = static_cast<unsigned long>(_wtol(t[2].c_str()));
        r.field = t[3];
        r.needle = t[4];
        r.severity = Lower(t[5]);
        r.technique = t[6];
        if (t.size() == 8) {
            for (const auto& ex : Split(t[7], L';')) {
                if (!ex.empty()) r.excludes.push_back(ex);
            }
        }
        rules.push_back(r);
    }
    return true;
}

// ---------------------------------------------------------------------------
// output helpers
// ---------------------------------------------------------------------------

std::string Utf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                        &s[0], n, nullptr, nullptr);
    return s;
}

void JsonEscape(const std::wstring& in, std::string& out) {
    out.push_back('"');
    char hex[8];
    for (wchar_t wc : in) {
        unsigned char c = static_cast<unsigned char>(wc);
        if (wc == L'"') out += "\\\"";
        else if (wc == L'\\') out += "\\\\";
        else if (wc == L'\n') out += "\\n";
        else if (wc == L'\r') out += "\\r";
        else if (wc == L'\t') out += "\\t";
        else if (c < 0x20) { snprintf(hex, sizeof(hex), "\\u%04x", c); out += hex; }
        else {
            // encode wchar as UTF-8 (BMP only; surrogates are rare in our fields)
            if (wc < 0x80) out.push_back(static_cast<char>(wc));
            else if (wc < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (wc >> 6)));
                out.push_back(static_cast<char>(0x80 | (wc & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xE0 | (wc >> 12)));
                out.push_back(static_cast<char>(0x80 | ((wc >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (wc & 0x3F)));
            }
        }
    }
    out.push_back('"');
}

std::string IsoFromFT(const LARGE_INTEGER& li) {
    FILETIME ft;
    ft.dwLowDateTime = li.LowPart;      // same 8-byte layout, different union
    ft.dwHighDateTime = li.HighPart;    // spelling across SDK headers
    SYSTEMTIME st;
    FileTimeToSystemTime(&ft, &st);
    char buf[40];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             st.wMilliseconds);
    return buf;
}

const size_t kFieldCap = 400;

std::wstring Clip(const std::wstring& v) {
    return v.size() > kFieldCap ? v.substr(0, kFieldCap) : v;
}

std::wstring ToWide(const std::string& s) {
    return std::wstring(s.begin(), s.end());  // argv is ASCII in our use
}

// ---------------------------------------------------------------------------
// shared collection state
// ---------------------------------------------------------------------------

struct Stats {
    std::atomic<unsigned long long> events{0};
    std::atomic<unsigned long long> matches{0};
    std::atomic<bool> overflow{false};
    std::mutex file_mutex;
    // Bounded match buffer held in memory until the window closes so the
    // cap keeps the highest-severity matches, not the first arrivals.
    std::vector<std::pair<int, std::string>> buffered;
    // Per-provider delivered event counts, printed in the final summary so
    // a provider that is enabled but silent on this Windows build is visible.
    std::map<std::wstring, unsigned long long> provider_events;
};

// fields worth carrying from any of our providers (try each event, keep hits)
const wchar_t* kFieldCandidates[] = {
    L"ScriptBlockText", L"ScriptBlockId", L"Path", L"Message",
    L"CommandLine", L"HostName", L"HostApplication",
    L"QueryName", L"QueryType", L"QueryResults",
    L"NamespaceName", L"Query", L"Operation", L"ProviderName", L"ClientMachine",
    L"ProcessName", L"NewProcessName", L"Application", L"FileName",
    L"TargetUserName", L"SubjectUserName",
    // Kernel providers (Kernel-Process / Kernel-Registry / Kernel-File).
    L"ImageName", L"KeyName", L"RelativeName", L"BaseName", L"ValueName",
};

// Numeric fields parsed into decimal strings so rules can match ports or
// pids exactly (rule field prefix '=') and normalization can map them.
const wchar_t* kNumericFieldCandidates[] = {
    L"PID", L"ProcessID", L"ParentProcessID", L"SessionID", L"ThreadID",
    L"CallingProcessId", L"TargetProcessId", L"OriginalProcessId",
    L"CallingThreadId", L"TargetThreadId", L"dport", L"sport", L"size",
};

std::wstring ParseStringField(krabs::parser& parser, const wchar_t* field) {
    try {
        return Clip(parser.parse<std::wstring>(field));
    } catch (...) {
        try {
            std::string a = parser.parse<std::string>(field);
            int n = MultiByteToWideChar(CP_UTF8, 0, a.c_str(), (int)a.size(), nullptr, 0);
            std::wstring w(static_cast<size_t>(n), 0);
            MultiByteToWideChar(CP_UTF8, 0, a.c_str(), (int)a.size(), &w[0], n);
            return Clip(w);
        } catch (...) {
            return L"";
        }
    }
}

template <typename T>
bool TryNumericField(krabs::parser& parser, const wchar_t* field, std::wstring* out) {
    try {
        T value = parser.parse<T>(field);
        *out = std::to_wstring(static_cast<unsigned long long>(value));
        return true;
    } catch (...) {
        return false;
    }
}

std::wstring ParseNumericField(krabs::parser& parser, const wchar_t* field) {
    std::wstring out;
    if (TryNumericField<unsigned short>(parser, field, &out)) return out;
    if (TryNumericField<unsigned int>(parser, field, &out)) return out;
    if (TryNumericField<unsigned long long>(parser, field, &out)) return out;
    return L"";
}

std::wstring HexByte(unsigned char v) {
    static const wchar_t* digits = L"0123456789abcdef";
    std::wstring out;
    out.push_back(digits[(v >> 4) & 0xF]);
    out.push_back(digits[v & 0xF]);
    return out;
}

std::wstring FormatIpAddress(const krabs::ip_address& ip) {
    if (ip.is_ipv6) {
        const unsigned char* b = ip.v6;
        std::wstring out;
        for (int i = 0; i < 8; ++i) {
            if (i) out.push_back(L':');
            out += HexByte(b[i * 2]);
            out += HexByte(b[i * 2 + 1]);
        }
        return out;
    }
    const unsigned char* b = reinterpret_cast<const unsigned char*>(&ip.v4);
    return std::to_wstring(b[0]) + L"." + std::to_wstring(b[1]) + L"." +
           std::to_wstring(b[2]) + L"." + std::to_wstring(b[3]);
}

std::wstring ParseIpField(krabs::parser& parser, const wchar_t* field) {
    try {
        return Clip(FormatIpAddress(parser.parse<krabs::ip_address>(field)));
    } catch (...) {
        return L"";
    }
}

std::string FormatClassicV4(const unsigned char* b) {
    return std::to_string(b[0]) + "." + std::to_string(b[1]) + "." +
           std::to_string(b[2]) + "." + std::to_string(b[3]);
}

std::string FormatClassicV6(const unsigned char* b) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%x:%x:%x:%x:%x:%x:%x:%x",
             (b[0] << 8) | b[1], (b[2] << 8) | b[3],
             (b[4] << 8) | b[5], (b[6] << 8) | b[7],
             (b[8] << 8) | b[9], (b[10] << 8) | b[11],
             (b[12] << 8) | b[13], (b[14] << 8) | b[15]);
    return std::string(buf);
}

struct ClassicNet {
    unsigned opcode = 0;
    unsigned version = 0;
    unsigned ip_version = 4;
    unsigned pid = 0;
    unsigned size = 0;
    unsigned short dport = 0;
    unsigned short sport = 0;
    unsigned char daddr[16] = {0};
    unsigned char saddr[16] = {0};
};

// Parse a classic TcpIp Connect/Accept payload. SEH-guarded: a malformed
// record returns 1 instead of taking the tap down.
int ParseClassicNet(const EVENT_RECORD& record, ClassicNet* out) {
    __try {
        const unsigned char* data =
            reinterpret_cast<const unsigned char*>(record.UserData);
        if (!data) return 2;
        size_t len = record.UserDataLength;
        if (len > 512) len = 512;
        unsigned opcode = record.EventHeader.EventDescriptor.Id;
        if (opcode == 0) opcode = record.EventHeader.EventDescriptor.Opcode;
        unsigned version = record.EventHeader.EventDescriptor.Version;
        bool v4connect = (opcode == 12 || opcode == 15);
        bool v6connect = (opcode == 28 || opcode == 31);
        if (!v4connect && !v6connect) return 3;
        if (version > 2) return 4;
        const unsigned char* p = data;
        const unsigned char* pend = data + len;
        auto read_u32 = [&](unsigned int& value) -> bool {
            if (pend - p < 4) return false;
            value = (unsigned int)p[0] | ((unsigned int)p[1] << 8) |
                    ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
            p += 4;
            return true;
        };
        unsigned int pid = 0, psize = 0;
        unsigned short dport = 0, sport = 0;
        unsigned char daddr[16] = {0}, saddr[16] = {0};
        if (version == 0) {
            if (!v4connect || pend - p < 20) return 5;
            memcpy(daddr, p, 4); p += 4;
            memcpy(saddr, p, 4); p += 4;
            if (pend - p < 4) return 6;
            dport = (unsigned short)((p[0] << 8) | p[1]); p += 2;
            sport = (unsigned short)((p[0] << 8) | p[1]); p += 2;
            if (!read_u32(psize)) return 7;
            if (!read_u32(pid)) return 8;
        } else {
            if (!read_u32(pid)) return 9;
            if (!read_u32(psize)) return 10;
            size_t ip_len = v6connect ? 16 : 4;
            if ((size_t)(pend - p) < ip_len * 2 + 4) return 11;
            memcpy(daddr, p, ip_len); p += ip_len;
            memcpy(saddr, p, ip_len); p += ip_len;
            dport = (unsigned short)((p[0] << 8) | p[1]); p += 2;
            sport = (unsigned short)((p[0] << 8) | p[1]); p += 2;
        }
        out->opcode = opcode;
        out->version = version;
        out->ip_version = v6connect ? 6 : 4;
        out->pid = pid;
        out->size = psize;
        out->dport = dport;
        out->sport = sport;
        memcpy(out->daddr, daddr, 16);
        memcpy(out->saddr, saddr, 16);
        return 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 99;
    }
}

}  // namespace

// console-ctrl bridge so Ctrl+C ends the session cleanly
static std::atomic<krabs::user_trace*> g_trace{nullptr};
// Separate classic kernel trace for network connect events. On stock
// Server 2022 the manifest Microsoft-Windows-Kernel-Network provider stays
// silent in a user trace even with EnableFlags set; the kernel_trace path
// enables EVENT_TRACE_FLAG_NETWORK_TCPIP at StartTrace instead.
static std::atomic<krabs::kernel_trace*> g_net_trace{nullptr};
static std::atomic<bool> g_net_trace_started{false};
static std::atomic<bool> g_net_trace_failed{false};
static std::atomic<unsigned long long> g_net_parse_faults{0};
static std::atomic<unsigned long long> g_net_id_hist[64];
static std::atomic<unsigned long long> g_net_op_hist[64];
static std::atomic<unsigned long long> g_net_code_hist[16];
static FILE* g_tap_dbg = nullptr;
static std::mutex g_net_err_mutex;
static std::string g_net_err;
static std::function<void(const EVENT_RECORD&, const krabs::trace_context&)> g_net_cb;
static void NetEventCallback(const EVENT_RECORD& record, const krabs::trace_context& ctx) {
    if (g_net_cb) g_net_cb(record, ctx);
}
static BOOL WINAPI CtrlHandler(DWORD type) {
    (void)type;
    krabs::user_trace* t = g_trace.load();
    if (t) { try { t->stop(); } catch (...) {} }
    krabs::kernel_trace* nt = g_net_trace.load();
    if (nt) { try { nt->stop(); } catch (...) {} }
    return TRUE;
}

int main(int argc, char** argv) {
    std::string rules_path, out_path = "plasma-tap-matches.jsonl";
    std::wstring providers_csv = L"powershell,wmi,dns";
    std::wstring session = L"PlasmaTap";
    unsigned long for_seconds = 0;
    size_t max_matches = 500;
    bool selftest = false;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : ""; };
        if (a == "--rules") rules_path = next();
        else if (a == "--out") out_path = next();
        else if (a == "--providers") providers_csv = ToWide(next());
        else if (a == "--for") for_seconds = strtoul(next().c_str(), nullptr, 10);
        else if (a == "--max-matches") max_matches = strtoul(next().c_str(), nullptr, 10);
        else if (a == "--session") session = ToWide(next());
        else if (a == "--selftest") selftest = true;
        else { fprintf(stderr, "unknown arg %s\n", a.c_str()); return 2; }
    }

    if (max_matches < 1) max_matches = 1;

    std::vector<Rule> rules;
    std::string err;
    if (!LoadRules(rules_path, rules, &err)) {
        printf("{\"ok\":false,\"error\":\"%s\"}\n", err.c_str());
        return 2;
    }

    if (selftest) {
        // no trace is opened; validates the rules + build, prints catalog
        printf("{\"ok\":true,\"rules\":%zu,\"mode\":\"selftest\"}\n", rules.size());
        return 0;
    }

    // resolve requested providers
    std::vector<std::wstring> requested;
    for (const auto& tok : Split(providers_csv, L',')) {
        if (!tok.empty()) requested.push_back(CanonicalProvider(Lower(tok)));
    }
    bool want_network = false;
    for (const auto& canonical : requested) {
        if (canonical == L"Microsoft-Windows-Kernel-Network") want_network = true;
    }

    krabs::user_trace trace(session);
    g_trace.store(&trace);
    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    Stats stats;
    std::vector<std::unique_ptr<krabs::provider<>>> providers;
    std::vector<std::wstring> enabled, unresolved;
    int enable_failed = 0;

    // One scoring callback shared by the user-mode trace and the classic
    // kernel network trace.
    auto handle_record = [&](const EVENT_RECORD& record,
                             const krabs::trace_context& ctx,
                             const std::wstring& canonical) {
        try {
            stats.events++;
            unsigned id = 0;
            std::wstring pname = canonical;
            std::wstring ename;
            std::vector<std::pair<std::wstring, std::wstring>> props;
            unsigned long long event_pid = record.EventHeader.ProcessId;
            LARGE_INTEGER ts_li = record.EventHeader.TimeStamp;
            std::string ts_iso = IsoFromFT(ts_li);
            if (canonical == L"Microsoft-Windows-Kernel-Network") {
                {
                    std::lock_guard<std::mutex> plock(stats.file_mutex);
                    stats.provider_events[canonical]++;
                }
                if (g_tap_dbg) { fprintf(g_tap_dbg, "enter id=%u op=%u ver=%u len=%u prov=%08x\n", record.EventHeader.EventDescriptor.Id, record.EventHeader.EventDescriptor.Opcode, record.EventHeader.EventDescriptor.Version, record.UserDataLength, (unsigned)record.EventHeader.ProviderId.Data1); fflush(g_tap_dbg); }
                g_net_id_hist[record.EventHeader.EventDescriptor.Id & 63].fetch_add(1);
                g_net_op_hist[record.EventHeader.EventDescriptor.Opcode & 63].fetch_add(1);
                ClassicNet cn;
                int prc = ParseClassicNet(record, &cn);
                if (g_tap_dbg) { fprintf(g_tap_dbg, "parsed prc=%d op=%u pid=%u dport=%u\n", prc, cn.opcode, cn.pid, (unsigned)cn.dport); fflush(g_tap_dbg); }
                if (prc == 3) return;
                if (prc != 0) {
                    g_net_parse_faults.fetch_add(1);
                    g_net_code_hist[prc & 15].fetch_add(1);
                    return;
                }
                id = cn.opcode;
                bool v6 = (cn.ip_version == 6);
                ename = v6 ? (id == 28 ? L"ConnectIPV6" : L"AcceptIPV6")
                           : (id == 12 ? L"ConnectIPV4" : L"AcceptIPV4");
                event_pid = cn.pid;
                props.emplace_back(L"PID", std::to_wstring(cn.pid));
                props.emplace_back(L"size", std::to_wstring(cn.size));
                props.emplace_back(L"dport", std::to_wstring(cn.dport));
                props.emplace_back(L"sport", std::to_wstring(cn.sport));
                props.emplace_back(L"daddr", ToWide(
                    v6 ? FormatClassicV6(cn.daddr) : FormatClassicV4(cn.daddr)));
                props.emplace_back(L"saddr", ToWide(
                    v6 ? FormatClassicV6(cn.saddr) : FormatClassicV4(cn.saddr)));
                if (g_tap_dbg) { fprintf(g_tap_dbg, "props done\n"); fflush(g_tap_dbg); }
            } else {
                krabs::schema schema(record, ctx.schema_locator);
                id = schema.event_id();
                try { pname = schema.provider_name(); } catch (...) { pname = canonical; }
                {
                    std::lock_guard<std::mutex> plock(stats.file_mutex);
                    stats.provider_events[canonical]++;
                }
                try { ename = schema.event_name(); } catch (...) { ename = L""; }
                LARGE_INTEGER ts = schema.timestamp();
                ts_iso = IsoFromFT(ts);
                event_pid = schema.process_id();

                // parse candidate fields once per event
                krabs::parser parser(schema);
                for (const wchar_t* f : kFieldCandidates) {
                    std::wstring v = ParseStringField(parser, f);
                    if (!v.empty()) props.emplace_back(f, v);
                }
                for (const wchar_t* f : kNumericFieldCandidates) {
                    std::wstring v = ParseNumericField(parser, f);
                    if (!v.empty()) props.emplace_back(f, v);
                }
                const wchar_t* kIpFields[] = {L"daddr", L"saddr"};
                for (const wchar_t* f : kIpFields) {
                    std::wstring v = ParseIpField(parser, f);
                    if (!v.empty()) props.emplace_back(f, v);
                }
            }

                // deterministic match pass: highest severity wins per
                // event (ties keep rule-file order)
                const Rule* hit = nullptr;
                std::wstring hit_field, hit_value;
                int hit_rank = -1;
                auto consider = [&](const Rule& r, const std::wstring& f,
                                    const std::wstring& v) {
                    int rank = SeverityRank(r.severity);
                    if (rank > hit_rank) {
                        hit = &r; hit_field = f; hit_value = v; hit_rank = rank;
                    }
                };
                for (const Rule& r : rules) {
                    if (r.provider != L"*" && Lower(r.provider) != Lower(pname)) continue;
                    if (r.event_id != 0 && r.event_id != id) continue;
                    if (r.field.empty()) {
                        if (!Excluded(r, ename) && ContainsCI(ename, r.needle)) consider(r, L"event_name", ename);
                    } else if (r.field == L"*") {
                        for (const auto& kv : props) {
                            if (!Excluded(r, kv.second) && ContainsCI(kv.second, r.needle)) { consider(r, kv.first, kv.second); break; }
                        }
                    } else if (r.field[0] == L'=') {
                        // Exact field=value match (e.g. =dport|4444).
                        std::wstring want = Lower(r.field.substr(1));
                        std::wstring needle = Lower(r.needle);
                        for (const auto& kv : props) {
                            if (Lower(kv.first) == want && Lower(kv.second) == needle
                                && !Excluded(r, kv.second)) {
                                consider(r, kv.first, kv.second); break;
                            }
                        }
                    } else {
                        for (const auto& kv : props) {
                            if (_wcsicmp(kv.first.c_str(), r.field.c_str()) == 0 &&
                                !Excluded(r, kv.second) && ContainsCI(kv.second, r.needle)) {
                                consider(r, kv.first, kv.second); break;
                            }
                        }
                    }
                    if (hit_rank >= 5) break;  // critical cannot be beaten
                }
                if (g_tap_dbg) { fprintf(g_tap_dbg, "match done hit=%d\n", hit ? 1 : 0); fflush(g_tap_dbg); }
                if (!hit) return;

                std::ostringstream line;
                line << "{\"ts\":\"" << ts_iso << "\""
                     << ",\"provider\":\"" << Utf8(pname) << "\""
                     << ",\"event_id\":" << id
                     << ",\"event_name\":\"" << Utf8(ename) << "\""
                     << ",\"pid\":" << event_pid
                     << ",\"rule\":\"" << Utf8(hit->name) << "\""
                     << ",\"severity\":\"" << Utf8(hit->severity) << "\""
                     << ",\"technique\":\"" << Utf8(hit->technique) << "\""
                     << ",\"field\":\"" << Utf8(hit_field) << "\"";
                line << ",\"snippet\":";
                std::string esc;
                JsonEscape(Clip(hit_value), esc);
                line << esc;
                line << ",\"props\":{";
                bool first = true;
                for (const auto& kv : props) {
                    if (!first) line << ",";
                    first = false;
                    std::string kesc;
                    JsonEscape(kv.first, kesc);
                    std::string vesc;
                    JsonEscape(kv.second, vesc);
                    line << kesc << ":" << vesc;
                }
                line << "}}";

                std::string rendered = line.str();
                if (g_tap_dbg) { fprintf(g_tap_dbg, "emit line len=%zu\n", rendered.size()); fflush(g_tap_dbg); }
                std::lock_guard<std::mutex> lock(stats.file_mutex);
                if (stats.buffered.size() < max_matches) {
                    stats.buffered.emplace_back(hit_rank, rendered);
                    stats.matches++;
                } else {
                    stats.overflow = true;
                    size_t weakest = 0;
                    for (size_t i = 1; i < stats.buffered.size(); ++i) {
                        if (stats.buffered[i].first < stats.buffered[weakest].first) {
                            weakest = i;
                        }
                    }
                    if (hit_rank > stats.buffered[weakest].first) {
                        stats.buffered[weakest] = std::make_pair(hit_rank, rendered);
                    }
                }
        } catch (...) {
            // a malformed event must never take the tap down
        }
    };

    for (const auto& canonical : requested) {
        if (canonical == L"Microsoft-Windows-Kernel-Network") continue;
        GUID g;
        if (!GuidFromName(canonical, &g)) { unresolved.push_back(canonical); continue; }
        auto p = std::make_unique<krabs::provider<>>(g);
        p->any(KeywordsFor(canonical));
        p->add_on_event_callback([&handle_record, canonical](const EVENT_RECORD& record, const krabs::trace_context& ctx) {
            handle_record(record, ctx, canonical);
        });
        providers.push_back(std::move(p));
        try {
            trace.enable(*providers.back());
            enabled.push_back(canonical);
        } catch (...) {
            // e.g. ETW-TI without an ELAM-signed PPL consumer, or a kernel
            // provider without elevation — record it and keep the rest.
            providers.pop_back();
            enable_failed++;
        }
    }

    if (enabled.empty() && !want_network) {
        printf("{\"ok\":false,\"error\":\"no providers enabled\",\"unresolved\":%zu,"
               "\"enable_failed\":%d}\n", unresolved.size(), enable_failed);
        return 3;
    }

    // Kernel network: classic kernel trace with EVENT_TRACE_FLAG_NETWORK_TCPIP
    // (krabsetw kt::construct_enable_flags ORs the flag at StartTrace). The
    // manifest provider stays enabled in the user trace too when requested
    // (zero events on Server 2022) but the kernel trace is what delivers.
    std::thread net_thread;
    if (want_network) {
        g_tap_dbg = fopen((out_path + ".dbg").c_str(), "w");
        net_thread = std::thread([session, &handle_record]() {
            try {
                g_net_cb = [&handle_record](const EVENT_RECORD& record,
                                            const krabs::trace_context& ctx) {
                    handle_record(record, ctx, L"Microsoft-Windows-Kernel-Network");
                };
                krabs::kernel_trace net_trace(session + L"-net");
                krabs::kernel::network_tcpip_provider net_provider;
                net_provider.add_on_event_callback([&handle_record](const EVENT_RECORD& record,
                                                                    const krabs::trace_context& ctx) {
                    handle_record(record, ctx, L"Microsoft-Windows-Kernel-Network");
                });
                net_trace.set_default_event_callback(&NetEventCallback);
                net_trace.enable(net_provider);
                g_net_trace.store(&net_trace);
                g_net_trace_started.store(true);
                net_trace.start();
            } catch (const std::exception& e) {
                g_net_trace_failed.store(true);
                std::lock_guard<std::mutex> lk(g_net_err_mutex);
                g_net_err = e.what();
            } catch (...) {
                g_net_trace_failed.store(true);
                std::lock_guard<std::mutex> lk(g_net_err_mutex);
                g_net_err = "unknown exception";
            }
            g_net_cb = nullptr;
            g_net_trace.store(nullptr);
        });
    }

    // duration window
    std::thread stopper;
    if (for_seconds > 0) {
        stopper = std::thread([for_seconds]() {
            std::this_thread::sleep_for(std::chrono::seconds(for_seconds));
            krabs::user_trace* t = g_trace.load();
            if (t) { try { t->stop(); } catch (...) {} }
            krabs::kernel_trace* nt = g_net_trace.load();
            if (nt) { try { nt->stop(); } catch (...) {} }
        });
    }

    int rc = 0;
    try {
        if (!enabled.empty()) {
            // krabsetw master split the lifecycle: start() = register + enable
            // + OpenTrace + blocking ProcessTrace. process() alone assumes an
            // already-opened session and fails instantly with open_trace_failure.
            // The --for stopper thread (or Ctrl+C) calls stop(), which ends the
            // blocking loop via ControlTrace on the session name.
            trace.start();
        } else if (stopper.joinable()) {
            stopper.join();
        } else if (net_thread.joinable()) {
            net_thread.join();
        }
    } catch (const std::exception& e) {
        printf("{\"ok\":false,\"error\":\"trace failed: %s\"}\n", e.what());
        rc = 3;
    } catch (...) {
        printf("{\"ok\":false,\"error\":\"trace failed (unknown)\"}\n");
        rc = 3;
    }
    if (stopper.joinable()) stopper.join();
    if (net_thread.joinable()) {
        krabs::kernel_trace* nt = g_net_trace.load();
        if (nt) { try { nt->stop(); } catch (...) {} }
        net_thread.join();
    }
    if (g_tap_dbg) { fclose(g_tap_dbg); g_tap_dbg = nullptr; }
    if (rc == 0 && want_network && g_net_trace_failed.load() && enabled.empty()) {
        printf("{\"ok\":false,\"error\":\"network kernel trace failed\"}\n");
        rc = 3;
    }

    // Flush the bounded severity-prioritised match buffer to the matches file.
    {
        std::lock_guard<std::mutex> lock(stats.file_mutex);
        if (!stats.buffered.empty()) {
            std::ofstream out(out_path, std::ios::app);
            for (const auto& item : stats.buffered) {
                out << item.second << "\n";
            }
        }
    }

    // final summary: counts only — the raw stream dies here
    std::ostringstream provider_counts;
    provider_counts << "{";
    bool first_provider = true;
    for (const auto& canonical : enabled) {
        unsigned long long count = 0;
        auto found = stats.provider_events.find(canonical);
        if (found != stats.provider_events.end()) count = found->second;
        if (!first_provider) provider_counts << ",";
        first_provider = false;
        std::string key_escaped;
        JsonEscape(canonical, key_escaped);
        provider_counts << key_escaped << ":" << count;
    }
    if (want_network) {
        unsigned long long count = 0;
        auto found = stats.provider_events.find(L"Microsoft-Windows-Kernel-Network");
        if (found != stats.provider_events.end()) count = found->second;
        if (!first_provider) provider_counts << ",";
        first_provider = false;
        provider_counts << "\"Microsoft-Windows-Kernel-Network\":" << count;
    }
    provider_counts << "}";
    size_t provider_total = enabled.size() + (want_network ? 1 : 0);
    bool net_ok = want_network && g_net_trace_started.load() && !g_net_trace_failed.load();
    std::string net_err_copy;
    { std::lock_guard<std::mutex> lk(g_net_err_mutex); net_err_copy = g_net_err; }
    std::string net_err_json;
    JsonEscape(ToWide(net_err_copy), net_err_json);
    std::string id_hist = "{";
    std::string op_hist = "{";
    std::string code_hist = "{";
    for (int i = 0; i < 64; ++i) {
        unsigned long long c = g_net_id_hist[i].load();
        if (c) { if (id_hist.size() > 1) id_hist += ","; id_hist += "\"" + std::to_string(i) + "\":" + std::to_string(c); }
        unsigned long long d = g_net_op_hist[i].load();
        if (d) { if (op_hist.size() > 1) op_hist += ","; op_hist += "\"" + std::to_string(i) + "\":" + std::to_string(d); }
    }
    id_hist += "}"; op_hist += "}";
    for (int i = 0; i < 16; ++i) {
        unsigned long long c = g_net_code_hist[i].load();
        if (c) { if (code_hist.size() > 1) code_hist += ","; code_hist += "\"" + std::to_string(i) + "\":" + std::to_string(c); }
    }
    code_hist += "}";
    printf("{\"ok\":true,\"events_seen\":%llu,\"matches\":%llu,"
           "\"overflow\":%s,\"providers\":%zu,\"rules\":%zu,"
           "\"enable_failed\":%d,\"network_kernel_trace\":%s,"
           "\"network_parse_faults\":%llu,"
           "\"id_hist\":%s,\"op_hist\":%s,\"code_hist\":%s,"
           "\"network_error\":%s,\"provider_events\":%s}\n",
           stats.events.load(), stats.matches.load(),
           stats.overflow.load() ? "true" : "false", provider_total, rules.size(),
           enable_failed, net_ok ? "true" : "false",
           g_net_parse_faults.load(), id_hist.c_str(), op_hist.c_str(),
           code_hist.c_str(), net_err_json.c_str(),
           provider_counts.str().c_str());
    return rc;
}
