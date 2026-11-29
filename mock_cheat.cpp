// mock_cheat_als.cpp - single-driver mock cheat against mock_game.exe.
// Driver: ALSysIO64.sys (ALCPU/Core Temp, 2.0.11.0) for physical R/W.
// No CR3 and no page-table reads: VA -> PA comes from the kernel PFN
// database (NtQuerySystemInformation SystemSuperfetchInformation class 6,
// each PFN entry reports the virtual address currently mapped to it), so the
// driver never has to map a page-table page - the thing that fails on 25H2.
// Build: g++ -O2 -static -o mock_cheat_als.exe mock_cheat_als.cpp -lpsapi -ladvapi32 -lntdll
// Run elevated with mock_game.exe and ALSysIO64.sys next to the exe.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <psapi.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstddef>
#include <cwchar>
#include <vector>
#include <string>
#include <algorithm>
#include "mock_game.h"

static bool enable_privilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid;
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

// --- driver ---------------------------------------------------------------

#pragma pack(push, 1)
struct AlsWriteReq {
    uint64_t pa;
    uint32_t size;
    uint8_t  data[4];
};
#pragma pack(pop)

class Als {
public:
    HANDLE h = INVALID_HANDLE_VALUE;

    bool open() {
        h = CreateFileW(L"\\\\.\\ALSysIO", GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        return h != INVALID_HANDLE_VALUE;
    }

    bool read(uint64_t pa, void* out, uint32_t n) {
        struct { uint64_t pa; uint32_t size; uint32_t pad; } req = { pa, n, 0 };
        DWORD ret = 0;
        return DeviceIoControl(h, 0x9C402618, &req, sizeof(req), out, n, &ret, nullptr) &&
               ret == n;
    }
    bool write32(uint64_t pa, uint32_t v) {
        AlsWriteReq req = {};
        req.pa = pa;
        req.size = 4;
        memcpy(req.data, &v, 4);
        DWORD ret = 0;
        return DeviceIoControl(h, 0x9C40261C, &req, sizeof(req), nullptr, 0, &ret, nullptr) != FALSE;
    }
};

static bool ensure_driver() {
    HANDLE h = CreateFileW(L"\\\\.\\ALSysIO", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return true; }
    wchar_t exe[MAX_PATH];
    if (!GetModuleFileNameW(nullptr, exe, MAX_PATH)) return false;
    wchar_t* slash = wcsrchr(exe, L'\\');
    if (!slash) return false;
    slash[1] = 0;
    std::wstring sys = std::wstring(exe) + L"ALSysIO64.sys";
    if (GetFileAttributesW(sys.c_str()) == INVALID_FILE_ATTRIBUTES) {
        printf("ALSysIO64.sys not next to exe\n");
        return false;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    SC_HANDLE svc = CreateServiceW(scm, L"ALSysIO64", L"ALSysIO64",
        SERVICE_START, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_IGNORE, sys.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS)
            svc = OpenServiceW(scm, L"ALSysIO64", SERVICE_START);
        if (!svc) { CloseServiceHandle(scm); return false; }
    }
    BOOL ok = StartServiceW(svc, 0, nullptr);
    DWORD e = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok || e == ERROR_SERVICE_ALREADY_RUNNING;
}

// --- PFN database (VA -> PA without page tables) ---------------------------

extern "C" NTSTATUS NTAPI NtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength);

struct SPF_INFO {
    ULONG Version;
    ULONG Magic;
    ULONG InfoClass;
    PVOID Data;
    ULONG Length;
};

struct PF_RANGE { ULONG_PTR BasePfn, PageCount; };
struct PF_RANGES { ULONG Version, Flags, RangeCount; PF_RANGE Ranges[1]; };
struct PF_RANGES_V1 { ULONG Version, RangeCount; PF_RANGE Ranges[1]; };

struct MEM_LIST {
    SIZE_T zero, free, modified, modified_no_write, bad;
    SIZE_T by_priority[8];
    SIZE_T repurposed[8];
    SIZE_T modified_page_file;
};

struct MMPFN_ID {
    uint64_t u1;
    SIZE_T PageFrameIndex;
    union { PVOID FileObject; PVOID VirtualAddress; } u2;
};

struct PF_REQUEST {
    ULONG Version;
    ULONG RequestFlags;
    SIZE_T PfnCount;
    MEM_LIST MemInfo;
    MMPFN_ID PageData[1];
};

static_assert(offsetof(PF_REQUEST, PageData) == 192, "PF_REQUEST");
static_assert(sizeof(MMPFN_ID) == 24, "MMPFN_ID");

static NTSTATUS spf(ULONG cls, void* data, ULONG len, PULONG ret) {
    SPF_INFO si = { 45, 0x6B756843, cls, data, len };
    return NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)79, &si, sizeof(si), ret);
}

static bool spf_ranges(std::vector<PF_RANGE>& out) {
    std::vector<uint8_t> buf(0x100);
    PF_RANGES* r = (PF_RANGES*)buf.data();
    r->Version = 2;
    r->Flags = 0;
    ULONG ret = 0;
    NTSTATUS st = spf(17, buf.data(), (ULONG)buf.size(), &ret);

    if (st == (NTSTATUS)0xC000000D) {
        std::vector<uint8_t> b2(0x100);
        PF_RANGES_V1* r1 = (PF_RANGES_V1*)b2.data();
        r1->Version = 1;
        st = spf(17, b2.data(), (ULONG)b2.size(), &ret);
        if (st == (NTSTATUS)0xC0000023 || st == (NTSTATUS)0xC0000004) {
            b2.resize(ret);
            r1 = (PF_RANGES_V1*)b2.data();
            r1->Version = 1;
            st = spf(17, b2.data(), (ULONG)b2.size(), &ret);
        }
        if (st < 0) return false;
        auto* rr = (PF_RANGES_V1*)b2.data();
        for (ULONG i = 0; i < rr->RangeCount; ++i) out.push_back(rr->Ranges[i]);
        return !out.empty();
    }

    if (st == (NTSTATUS)0xC0000023 || st == (NTSTATUS)0xC0000004) {
        buf.resize(ret);
        r = (PF_RANGES*)buf.data();
        r->Version = 2;
        r->Flags = 0;
        st = spf(17, buf.data(), (ULONG)buf.size(), &ret);
        if (st < 0) return false;
    } else if (st < 0) {
        return false;
    }

    auto* rr = (PF_RANGES*)buf.data();
    for (ULONG i = 0; i < rr->RangeCount; ++i) out.push_back(rr->Ranges[i]);
    return !out.empty();
}

// Ask the kernel which VA is mapped by each PFN in [base_pfn, base_pfn+count).
// on_hit returns false to keep scanning.
template <typename Fn>
static bool spf_scan_pfns(ULONG_PTR base_pfn, ULONG_PTR count, Fn on_hit) {
    for (ULONG_PTR pfn = base_pfn; pfn < base_pfn + count; pfn += 4096) {
        uint32_t n = (uint32_t)std::min<ULONG_PTR>(4096, base_pfn + count - pfn);
        size_t len = 192 + (size_t)n * 24;
        std::vector<uint8_t> req(len, 0);
        PF_REQUEST* q = (PF_REQUEST*)req.data();
        q->Version = 1;
        q->RequestFlags = 1;
        q->PfnCount = n;
        for (uint32_t i = 0; i < n; ++i) q->PageData[i].PageFrameIndex = pfn + i;
        ULONG ret = 0;
        NTSTATUS st = spf(6, req.data(), (ULONG)req.size(), &ret);
        if (st < 0) return false;
        for (uint32_t i = 0; i < n; ++i)
            if (!on_hit((uint64_t)q->PageData[i].u2.VirtualAddress,
                        (uint64_t)q->PageData[i].PageFrameIndex << 12))
                return true;
    }
    return true;
}

// Resolve a page-aligned VA to its physical address. The Superfetch ranges are
// cheap and cover the process working set; the full PFN sweep is the fallback.
static uint64_t va_to_pa(uint64_t va) {
    uint64_t found = 0;
    std::vector<PF_RANGE> ranges;
    if (spf_ranges(ranges)) {
        for (const auto& r : ranges) {
            if (found) break;
            spf_scan_pfns(r.BasePfn, r.PageCount, [&](uint64_t page_va, uint64_t pa) {
                if (page_va == va) { found = pa; return false; }
                return true;
            });
        }
    }
    if (found) return found;
    spf_scan_pfns(0, 0x100000, [&](uint64_t page_va, uint64_t pa) {
        if (page_va == va) { found = pa; return false; }
        return true;
    });
    return found;
}

static bool read_va(Als& d, uint64_t va, void* out, uint32_t n) {
    uint8_t* p = (uint8_t*)out;
    while (n) {
        uint32_t off = (uint32_t)(va & 0xFFF);
        uint32_t c = n > 0x1000 - off ? 0x1000 - off : n;
        uint64_t pa = va_to_pa(va & ~0xFFFULL);
        if (!pa) return false;
        if (!d.read(pa + off, p, c)) return false;
        va += c; p += c; n -= c;
    }
    return true;
}

static bool write_va(Als& d, uint64_t va, const void* in, uint32_t n) {
    const uint8_t* p = (const uint8_t*)in;
    while (n) {
        uint32_t off = (uint32_t)(va & 0xFFF);
        uint32_t c = n > 0x1000 - off ? 0x1000 - off : n;
        uint64_t pa = va_to_pa(va & ~0xFFFULL);
        if (!pa) return false;
        for (uint32_t i = 0; i < c; i += 4) {
            uint32_t v = 0, m = c - i > 4 ? 4 : c - i;
            memcpy(&v, p + i, m);
            if (!d.write32(pa + off + i, v)) return false;
        }
        va += c; p += c; n -= c;
    }
    return true;
}

// --- EPROCESS lookup via the handle table (reported, not required) --------

struct SHI {
    ULONG_PTR Count;
    ULONG_PTR Reserved;
    struct SHE {
        PVOID Object;
        ULONG_PTR Pid;
        ULONG_PTR Handle;
        ULONG Access;
        USHORT Creator;
        USHORT Type;
        ULONG Attr;
        ULONG Reserved;
    } Entries[1];
};

static uint64_t handle_to_eprocess(HANDLE h, DWORD pid) {
    ULONG ret = 0;
    std::vector<uint8_t> buf(0x10000);
    NTSTATUS st = (NTSTATUS)0xC0000004;
    for (int tries = 0; tries < 8; ++tries) {
        st = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)64,
            buf.data(), (ULONG)buf.size(), &ret);
        if (st != (NTSTATUS)0xC0000004 && st != (NTSTATUS)0xC0000023)
            break;
        buf.resize((size_t)ret + 0x10000);
    }
    if (st < 0) return 0;
    auto* s = (SHI*)buf.data();
    for (ULONG_PTR i = 0; i < s->Count; ++i)
        if (s->Entries[i].Pid == (ULONG_PTR)pid && s->Entries[i].Handle == (ULONG_PTR)h)
            return (uint64_t)s->Entries[i].Object;
    return 0;
}

// --- mock game ------------------------------------------------------------

static bool read_mock_state(const wchar_t* path, uint64_t& va) {
    FILE* f = nullptr;
    _wfopen_s(&f, path, L"r");
    if (!f) return false;
    unsigned long long v = 0;
    unsigned long pid = 0;
    int n = fscanf_s(f, "%llx %lu", &v, &pid);
    fclose(f);
    if (n < 1) return false;
    va = (uint64_t)v;
    return true;
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (!enable_privilege(L"SeLoadDriverPrivilege")) {
        printf("SeLoadDriverPrivilege not enabled (%lu)\n", GetLastError());
        return 1;
    }
    enable_privilege(L"SeProfileSingleProcessPrivilege");
    enable_privilege(L"SeDebugPrivilege");

    if (!ensure_driver()) { printf("driver load failed\n"); return 1; }
    Als d;
    if (!d.open()) { printf("open \\\\.\\ALSysIO failed (%lu)\n", GetLastError()); return 1; }
    printf("driver ok\n");

    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    wchar_t* slash = wcsrchr(exe, L'\\');
    if (!slash) return 1;
    slash[1] = 0;
    std::wstring dir = exe;
    std::wstring mock = dir + L"mock_game.exe";
    if (GetFileAttributesW(mock.c_str()) == INVALID_FILE_ATTRIBUTES) {
        printf("mock_game.exe not next to exe\n");
        return 1;
    }

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(mock.c_str(), nullptr, nullptr, nullptr, FALSE,
                        CREATE_NEW_CONSOLE, nullptr, dir.c_str(), &si, &pi)) {
        printf("CreateProcess %lu\n", GetLastError());
        return 1;
    }
    printf("mock started pid=%lu\n", pi.dwProcessId);

    std::wstring state_path = dir + L"mock_state.txt";
    uint64_t state_va = 0;
    for (int i = 0; i < 50 && !read_mock_state(state_path.c_str(), state_va); ++i)
        Sleep(100);
    if (!state_va) { printf("mock state not found\n"); return 1; }
    printf("game state va=%llx\n", (unsigned long long)state_va);

    uint64_t ep_va = handle_to_eprocess(pi.hProcess, GetCurrentProcessId());
    if (ep_va) printf("eprocess va=%llx\n", (unsigned long long)ep_va);

    GameState g = {};
    if (!read_va(d, state_va, &g, sizeof(g))) {
        printf("read game state failed (page not resident?)\n");
        return 1;
    }
    printf("state magic=%08x health=%u x=%.1f y=%.1f z=%.1f yaw=%.1f\n",
           g.magic, g.health, g.x, g.y, g.z, g.yaw);
    if (g.magic != GAME_MAGIC) { printf("bad magic\n"); return 1; }

    uint32_t hp = 1337;
    if (!write_va(d, state_va + offsetof(GameState, health), &hp, 4)) {
        printf("write health failed\n");
        return 1;
    }
    GameState h = {};
    if (!read_va(d, state_va, &h, sizeof(h))) { printf("re-read failed\n"); return 1; }
    printf("after write health=%u\n", h.health);

    return h.health == 1337 ? 0 : 1;
}
