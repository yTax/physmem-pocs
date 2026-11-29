// mock_cheat.cpp - SIV physical R/W + Superfetch/handle-table CR3 + mock game R/W
// run elevated, mock_game.exe and SIVX64.sys next to this exe.
// build: cl /nologo /O2 /EHsc mock_cheat.cpp /link advapi32.lib psapi.lib
//        g++ -O2 -static -o mock_cheat.exe mock_cheat.cpp -lpsapi -ladvapi32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <psapi.h>
#include <winternl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstddef>
#include <cwchar>
#include <vector>
#include <string>
#include <algorithm>
#include "mock_game.h"

#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#endif

enum { IO_READ = 0x10, IO_RW = 0x14 };

#pragma pack(push, 1)
struct Rwhdr {
    uint64_t phys;
    uint32_t size;
    uint16_t pad0;
    uint16_t flags;
    uint32_t pad1;
    uint16_t count;
    uint8_t  pad2[0x30 - 0x16];
};
struct Rwent {
    uint32_t off, mask, val, old, now, pad;
};
#pragma pack(pop)
static_assert(sizeof(Rwhdr) == 0x30, "Rwhdr");
static_assert(sizeof(Rwent) == 0x18, "Rwent");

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

static HANDLE open_device() {
    return CreateFileW(L"\\\\.\\SIVDRIVER", GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
}

class Argus {
public:
    HANDLE h = INVALID_HANDLE_VALUE;

    bool open() {
        h = CreateFileW(L"\\\\.\\ArgusMonitorCTLD", GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        return handshake();
    }

    bool read(uint64_t pa, void* out, uint32_t n) {
        uint8_t* p = (uint8_t*)out;
        while (n) {
            uint32_t c = n > 4 ? 4 : n;
            uint32_t v = 0;
            if (!read32(pa, v)) return false;
            memcpy(p, &v, c);
            pa += c; p += c; n -= c;
        }
        return true;
    }

    bool read14(uint64_t pa, void* out, uint32_t size) {
        if (pa < 0x80000000ULL) return read(pa, out, size);
        uint8_t* p = (uint8_t*)out;
        while (size) {
            uint64_t base = pa & ~0xFFFULL;
            uint32_t off = (uint32_t)(pa & 0xFFF);
            uint32_t c = size;
            if (c > 0x1000 - off) c = 0x1000 - off;
            if (!map(1, base, 0x1000)) return false;
            for (uint32_t i = 0; i < c; i += 4) {
                uint32_t v = 0;
                uint32_t n = c - i > 4 ? 4 : c - i;
                if (!read_dw(1, off + i, v)) { unmap(1); return false; }
                memcpy(p + i, &v, n);
            }
            unmap(1);
            pa += c; p += c; size -= c;
        }
        return true;
    }
    bool read14f(uint64_t pa, void* out, uint32_t size, uint16_t) {
        return read14(pa, out, size);
    }

    bool write32(uint64_t pa, uint32_t v) {
        uint64_t base = pa & ~0xFFFULL;
        uint32_t off = (uint32_t)(pa & 0xFFF);
        if (base < 0x80000000ULL) return false;
        if (!map(0, base, 0x1000)) return false;
        bool ok = write_dw(0, off, v);
        unmap(0);
        return ok;
    }

private:
    bool ioctl(DWORD code, const std::vector<uint8_t>& in, std::vector<uint8_t>& out, DWORD outlen) {
        out.resize(outlen);
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, code, (void*)in.data(), (DWORD)in.size(),
                                  outlen ? out.data() : nullptr, outlen, &ret, nullptr);
        if (!ok) return false;
        out.resize(ret);
        return true;
    }
    static std::vector<uint8_t> add_chk(std::vector<uint8_t> d, size_t total) {
        d.resize(total - 2, 0);
        uint16_t s = 0;
        for (uint8_t b : d) s = (uint16_t)(s + b);
        d.push_back((uint8_t)(s >> 8));
        d.push_back((uint8_t)(s & 0xFF));
        return d;
    }
    static bool strip(std::vector<uint8_t>& d) {
        if (d.size() < 2) return false;
        d.resize(d.size() - 2);
        return true;
    }
    bool handshake() {
        std::vector<uint8_t> in(0x1FE, 0), out;
        in = add_chk(in, 0x200);
        if (!ioctl(0x9c402b74, in, out, 0x210)) return false;
        return out.size() > 0;
    }
    bool read32(uint64_t pa, uint32_t& v) {
        std::vector<uint8_t> in(16, 0), out;
        memcpy(in.data(), &pa, 8);
        uint32_t bus = 0xFF, cache = 0;
        memcpy(in.data() + 8, &bus, 4);
        memcpy(in.data() + 12, &cache, 4);
        in = add_chk(in, 0x20);
        if (!ioctl(0x9c402994, in, out, 0x18)) return false;
        if (!strip(out) || out.size() < 4) return false;
        memcpy(&v, out.data(), 4);
        return true;
    }
    bool read_dw(uint32_t slot, uint32_t off, uint32_t& v) {
        std::vector<uint8_t> in(8, 0), out;
        memcpy(in.data(), &slot, 4);
        memcpy(in.data() + 4, &off, 4);
        in = add_chk(in, 0x18);
        if (!ioctl(0x9c4020d8, in, out, 0x18)) return false;
        if (!strip(out) || out.size() < 4) return false;
        memcpy(&v, out.data(), 4);
        return true;
    }
    bool map(uint32_t slot, uint64_t pa, uint32_t size) {
        std::vector<uint8_t> in(24, 0), out;
        memcpy(in.data(), &slot, 4);
        memcpy(in.data() + 4, &pa, 8);
        memcpy(in.data() + 12, &size, 4);
        uint32_t bus = 0xFF, force = 1;
        memcpy(in.data() + 16, &bus, 4);
        memcpy(in.data() + 20, &force, 4);
        in = add_chk(in, 0x28);
        return ioctl(0x9c403a54, in, out, 0x20);
    }
    bool write_dw(uint32_t slot, uint32_t off, uint32_t v) {
        std::vector<uint8_t> in(12, 0), out;
        memcpy(in.data(), &slot, 4);
        memcpy(in.data() + 4, &off, 4);
        memcpy(in.data() + 8, &v, 4);
        in = add_chk(in, 0x20);
        return ioctl(0x9c403d3c, in, out, 0);
    }
    void unmap(uint32_t slot) {
        std::vector<uint8_t> in(4, 0), out;
        memcpy(in.data(), &slot, 4);
        in = add_chk(in, 0x18);
        ioctl(0x9c402934, in, out, 0);
    }
};
static bool ensure_argus() {
    HANDLE h = CreateFileW(L"\\\\.\\ArgusMonitorCTLD", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return true; }
    wchar_t exe[MAX_PATH];
    if (!GetModuleFileNameW(nullptr, exe, MAX_PATH)) return false;
    wchar_t* slash = wcsrchr(exe, L'\\');
    if (!slash) return false;
    slash[1] = 0;
    std::wstring sys = std::wstring(exe) + L"ArgusMonitor.sys";
    if (GetFileAttributesW(sys.c_str()) == INVALID_FILE_ATTRIBUTES) {
        printf("ArgusMonitor.sys not next to exe\n");
        return false;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    SC_HANDLE svc = CreateServiceW(scm, L"ArgusMonitorCTL", L"ArgusMonitorCTL",
        SERVICE_START, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_IGNORE, sys.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_EXISTS)
            svc = OpenServiceW(scm, L"ArgusMonitorCTL", SERVICE_START);
        if (!svc) { CloseServiceHandle(scm); return false; }
    }
    BOOL ok = StartServiceW(svc, 0, nullptr);
    DWORD e = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok || e == ERROR_SERVICE_ALREADY_RUNNING;
}

// --- Superfetch structures ---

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

extern "C" NTSTATUS NTAPI NtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength);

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

static uint64_t find_page_pa(uint64_t target_va) {
    std::vector<PF_RANGE> ranges;
    if (!spf_ranges(ranges)) {
        printf("superfetch ranges failed\n");
        return 0;
    }
    printf("ranges %zu\n", ranges.size());
    for (const auto& r : ranges) {
        for (ULONG_PTR pfn = r.BasePfn; pfn < r.BasePfn + r.PageCount; pfn += 4096) {
            uint32_t n = (uint32_t)std::min<ULONG_PTR>(4096, r.BasePfn + r.PageCount - pfn);
            size_t len = 192 + (size_t)n * 24;
            std::vector<uint8_t> req(len, 0);
            PF_REQUEST* q = (PF_REQUEST*)req.data();
            q->Version = 1;
            q->RequestFlags = 1;
            q->PfnCount = n;
            for (uint32_t i = 0; i < n; ++i) q->PageData[i].PageFrameIndex = pfn + i;
            ULONG ret = 0;
            NTSTATUS st = spf(6, req.data(), (ULONG)req.size(), &ret);
            if (st < 0) {
                printf("pfn query failed %08lx\n", (unsigned long)st);
                return 0;
            }
            for (uint32_t i = 0; i < n; ++i) {
                uint64_t va = (uint64_t)q->PageData[i].u2.VirtualAddress;
                if (va == target_va)
                    return (uint64_t)q->PageData[i].PageFrameIndex << 12;
            }
        }
    }
    return 0;
}

// --- handle table ---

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
    printf("handle query st=%08lx ret=%lu\n", (unsigned long)st, ret);
    if (st < 0) return 0;
    auto* s = (SHI*)buf.data();
    printf("handle count=%llu pid=%lu handle=%llx\n",
           (unsigned long long)s->Count, pid, (unsigned long long)(ULONG_PTR)h);
    for (ULONG_PTR i = 0; i < s->Count; ++i) {
        if (s->Entries[i].Pid == (ULONG_PTR)pid &&
            s->Entries[i].Handle == (ULONG_PTR)h) {
            printf("handle entry obj=%llx\n", (unsigned long long)(ULONG_PTR)s->Entries[i].Object);
            return (uint64_t)s->Entries[i].Object;
        }
    }
    return 0;
}

static uint64_t translate(Argus& d, uint64_t cr3, uint64_t va) {
    uint64_t table = cr3;
    for (int i = 0; i < 3; ++i) {
        uint64_t e = 0;
        uint32_t idx = (uint32_t)((va >> (39 - i * 9)) & 0x1FF);
        if (!d.read(table + idx * 8, &e, 8) || !(e & 1)) return 0;
        if (i == 1 && (e & 0x80))
            return (e & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
        if (i == 2 && (e & 0x80))
            return (e & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
        table = e & 0x000FFFFFFFFFF000ULL;
    }
    uint64_t e = 0;
    uint32_t idx = (uint32_t)((va >> 12) & 0x1FF);
    if (!d.read(table + idx * 8, &e, 8) || !(e & 1)) return 0;
    return (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFF);
}

static uint64_t translate14(Argus& d, uint64_t cr3, uint64_t va) {
    uint64_t table = cr3;
    std::vector<uint8_t> page(0x1000);
    for (int i = 0; i < 3; ++i) {
        uint32_t idx = (uint32_t)((va >> (39 - i * 9)) & 0x1FF);
        if (!d.read14(table, page.data(), 0x1000)) return 0;
        uint64_t e = 0;
        memcpy(&e, page.data() + idx * 8, 8);
        if (!(e & 1)) return 0;
        if (i == 1 && (e & 0x80)) return (e & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
        if (i == 2 && (e & 0x80)) return (e & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
        table = e & 0x000FFFFFFFFFF000ULL;
    }
    uint32_t idx = (uint32_t)((va >> 12) & 0x1FF);
    if (!d.read14(table, page.data(), 0x1000)) return 0;
    uint64_t e = 0;
    memcpy(&e, page.data() + idx * 8, 8);
    if (!(e & 1)) return 0;
    return (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFF);
}

static uint64_t translate5(Argus& d, uint64_t cr3, uint64_t va) {
    uint64_t table = cr3;
    std::vector<uint8_t> page(0x1000);
    for (int i = 0; i < 4; ++i) {
        uint32_t idx = (uint32_t)((va >> (48 - i * 9)) & 0x1FF);
        if (!d.read14(table, page.data(), 0x1000)) return 0;
        uint64_t e = 0;
        memcpy(&e, page.data() + idx * 8, 8);
        if (!(e & 1)) return 0;
        if (i == 2 && (e & 0x80)) return (e & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
        if (i == 3 && (e & 0x80)) return (e & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
        table = e & 0x000FFFFFFFFFF000ULL;
    }
    uint32_t idx = (uint32_t)((va >> 12) & 0x1FF);
    if (!d.read14(table, page.data(), 0x1000)) return 0;
    uint64_t e = 0;
    memcpy(&e, page.data() + idx * 8, 8);
    if (!(e & 1)) return 0;
    return (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFF);
}

static bool kernel_ok(Argus& d, uint64_t kpa) {
    if (!kpa) return false;
    std::vector<uint8_t> page(0x1000);
    return d.read14(kpa & ~0xFFFULL, page.data(), 0x1000) &&
           page[0] == 'M' && page[1] == 'Z';
}

static uint64_t translate_dbg(Argus& d, uint64_t cr3, uint64_t va) {
    uint64_t table = cr3;
    for (int i = 0; i < 3; ++i) {
        uint32_t idx = (uint32_t)((va >> (39 - i * 9)) & 0x1FF);
        uint64_t e = 0;
        bool ok = d.read(table + idx * 8, &e, 8);
        printf("va %llx lvl%d table=%llx idx=%x e=%llx ok=%d present=%d\n",
               (unsigned long long)va, i, (unsigned long long)table, idx,
               (unsigned long long)e, ok, (int)(e & 1));
        if (!ok || !(e & 1)) return 0;
        if (i == 1 && (e & 0x80)) return (e & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
        if (i == 2 && (e & 0x80)) return (e & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
        table = e & 0x000FFFFFFFFFF000ULL;
    }
    uint32_t idx = (uint32_t)((va >> 12) & 0x1FF);
    uint64_t e = 0;
    bool ok = d.read(table + idx * 8, &e, 8);
    printf("va %llx lvl3 table=%llx idx=%x e=%llx ok=%d present=%d\n",
           (unsigned long long)va, (unsigned long long)table, idx,
           (unsigned long long)e, ok, (int)(e & 1));
    if (!ok || !(e & 1)) return 0;
    return (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFF);
}

static uint64_t cr3_from_page(Argus& d, uint64_t ep_page_pa, uint64_t kernel_base) {
    std::vector<uint8_t> page(0x1000);
    if (!d.read14(ep_page_pa, page.data(), 0x1000)) return 0;
    for (uint32_t off = 0; off + 8 <= 0x1000; off += 8) {
        uint64_t cand = 0;
        memcpy(&cand, page.data() + off, 8);
        cand &= 0x000FFFFFFFFFF000ULL;
        if (!cand) continue;
        uint64_t kp4 = translate14(d, cand, kernel_base);
        uint64_t kp5 = kp4 ? 0 : translate5(d, cand, kernel_base);
        if (kernel_ok(d, kp4) || kernel_ok(d, kp5)) {
            printf("cr3 candidate +%x = %llx %s\n", off, (unsigned long long)cand,
                   kp5 ? "5lvl" : "4lvl");
            return cand;
        }
    }
    return 0;
}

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

    if (!ensure_argus()) { printf("driver load failed\n"); return 1; }
    Argus d;
    if (!d.open()) { printf("open SIVDRIVER %lu\n", GetLastError()); return 1; }
    printf("device ok\n");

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
    printf("mock started\n");

    std::wstring state_path = dir + L"mock_state.txt";
    uint64_t mock_va = 0;
    for (int i = 0; i < 50 && !read_mock_state(state_path.c_str(), mock_va); ++i)
        Sleep(100);
    if (!mock_va) {
        printf("mock state not found\n");
        return 1;
    }
    printf("mock pid=%lu state=%llx\n", pi.dwProcessId, (unsigned long long)mock_va);

    uint64_t ep_va = handle_to_eprocess(pi.hProcess, GetCurrentProcessId());
    if (!ep_va) { printf("handle-table EPROCESS lookup failed\n"); return 1; }
    printf("eprocess va=%llx\n", (unsigned long long)ep_va);

    uint64_t ep_pa = find_page_pa(ep_va & ~0xFFFULL);
    if (!ep_pa) { printf("superfetch EPROCESS page failed\n"); return 1; }
    printf("eprocess pa=%llx\n", (unsigned long long)ep_pa);

    std::vector<uint8_t> epage(0x1000);
    bool have_epage = d.read14(ep_pa, epage.data(), 0x1000);
    if (have_epage) {
        for (size_t i = 0; i + 9 < epage.size(); ++i) {
            if (!_strnicmp((char*)epage.data() + i, "mock_game", 9)) {
                printf("epage name offset=%zx: %.15s\n", i, (char*)epage.data() + i);
                break;
            }
        }
    }

    LPVOID bases[8] = {};
    DWORD needed = 0;
    uint64_t kernel_base = 0;
    if (EnumDeviceDrivers(bases, sizeof(bases), &needed) && bases[0])
        kernel_base = (uint64_t)bases[0];

    uint64_t cr3 = 0;
    if (have_epage) {
        memcpy(&cr3, epage.data() + (ep_va & 0xFFF) + 0x28, 8);
        cr3 &= 0x000FFFFFFFFFF000ULL;
    }
    printf("cr3 +28 = %llx\n", (unsigned long long)cr3);
    if (!cr3) { printf("cr3 read failed\n"); return 1; }

    {
        std::vector<uint8_t> z(0x1000);
        bool zok = d.read14(cr3, z.data(), 0x1000);
        uint64_t q = 0;
        bool qok = d.read(cr3, &q, 8);
        printf("cr3 page read14=%d read10=%d first=%llx\n", zok, qok,
               (unsigned long long)q);
        bool zok1 = d.read14f(cr3, z.data(), 0x1000, 0x8001);
        std::vector<uint8_t> small(0x200);
        bool zok2 = d.read(cr3, small.data(), 0x200);
        printf("cr3 page flags14=8001:%d read10_200:%d\n", zok1, zok2);
        if (zok) {
            uint64_t e0 = 0;
            memcpy(&e0, z.data() + 0x1F0 * 8, 8);
            printf("pml4e[1f0]=%llx\n", (unsigned long long)e0);
        }
        if (zok1) {
            uint64_t e0 = 0;
            memcpy(&e0, z.data() + 0x1F0 * 8, 8);
            printf("pml4e[1f0] cached=%llx\n", (unsigned long long)e0);
        }
    }
    printf("cr3=%llx\n", (unsigned long long)cr3);

    bool five = false;
    if (kernel_base) {
        uint64_t kp4 = translate14(d, cr3, kernel_base);
        uint64_t kp5 = translate5(d, cr3, kernel_base);
        bool ok4 = kernel_ok(d, kp4);
        bool ok5 = kernel_ok(d, kp5);
        five = !ok4 && ok5;
        printf("kernel base=%llx kpa4=%llx kpa5=%llx mz4=%d mz5=%d five=%d\n",
               (unsigned long long)kernel_base, (unsigned long long)kp4,
               (unsigned long long)kp5, ok4, ok5, five);
    }

    uint64_t mock_pa = five ? translate5(d, cr3, mock_va) : translate14(d, cr3, mock_va);
    if (!mock_pa) { printf("mock va translate failed\n"); return 1; }

    std::vector<uint8_t> mpage(0x1000);
    if (!d.read14(mock_pa & ~0xFFFULL, mpage.data(), 0x1000)) {
        printf("mock page read failed\n");
        return 1;
    }
    GameState g = {};
    memcpy(&g, mpage.data() + (mock_pa & 0xFFF), sizeof(g));
    printf("state magic=%08x health=%u x=%.1f y=%.1f z=%.1f yaw=%.1f\n",
           g.magic, g.health, g.x, g.y, g.z, g.yaw);

    if (g.magic != GAME_MAGIC) { printf("bad magic\n"); return 1; }

    d.write32(mock_pa + offsetof(GameState, health), 1337);
    GameState h = {};
    if (d.read14(mock_pa & ~0xFFFULL, mpage.data(), 0x1000))
        memcpy(&h, mpage.data() + (mock_pa & 0xFFF), sizeof(h));
    printf("after write health=%u\n", h.health);

    return h.health == 1337 ? 0 : 1;
}
