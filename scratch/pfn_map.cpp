// scratch: does the PFN DB give us a full resident VA->PA map?
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstddef>
#include <vector>
#include <algorithm>

extern "C" NTSTATUS NTAPI NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

struct SPF_INFO { ULONG Version, Magic, InfoClass; PVOID Data; ULONG Length; };
struct PF_RANGE { ULONG_PTR BasePfn, PageCount; };
struct PF_RANGES { ULONG Version, Flags, RangeCount; PF_RANGE Ranges[1]; };
struct PF_RANGES_V1 { ULONG Version, RangeCount; PF_RANGE Ranges[1]; };
struct MEM_LIST {
    SIZE_T zero, free, modified, modified_no_write, bad;
    SIZE_T by_priority[8];
    SIZE_T repurposed[8];
    SIZE_T modified_page_file;
};
struct MMPFN_ID { uint64_t u1; SIZE_T PageFrameIndex; union { PVOID FileObject; PVOID VirtualAddress; } u2; };
struct PF_REQUEST { ULONG Version, RequestFlags; SIZE_T PfnCount; MEM_LIST Mem; MMPFN_ID PageData[1]; };
static_assert(offsetof(PF_REQUEST, PageData) == 192, "");

static NTSTATUS spf(ULONG cls, void* d, ULONG len, PULONG ret) {
    SPF_INFO si = { 45, 0x6B756843, cls, d, len };
    return NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)79, &si, sizeof(si), ret);
}

int main() {
    // class 79 needs these even when already elevated
    struct Priv {
        static void on(const wchar_t* n) {
            HANDLE t = nullptr;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
            LUID l; TOKEN_PRIVILEGES tp = {};
            if (LookupPrivilegeValueW(nullptr, n, &l)) {
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Luid = l;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                AdjustTokenPrivileges(t, FALSE, &tp, sizeof(tp), nullptr, nullptr);
            }
            CloseHandle(t);
        }
    };
    Priv::on(L"SeProfileSingleProcessPrivilege");
    Priv::on(L"SeDebugPrivilege");
    Priv::on(L"SeLoadDriverPrivilege");

    std::vector<uint8_t> buf(0x200);
    PF_RANGES* r = (PF_RANGES*)buf.data();
    r->Version = 2; r->Flags = 0;
    ULONG ret = 0;
    NTSTATUS st = spf(17, buf.data(), (ULONG)buf.size(), &ret);
    if (st == (NTSTATUS)0xC000000D) {
        printf("v1 fallback\n");
        return 1;
    }
    if (st == (NTSTATUS)0xC0000023 || st == (NTSTATUS)0xC0000004) {
        buf.resize(ret);
        r = (PF_RANGES*)buf.data(); r->Version = 2; r->Flags = 0;
        st = spf(17, buf.data(), (ULONG)buf.size(), &ret);
    }
    printf("ranges st=%08lx count=%lu\n", (unsigned long)st, r->RangeCount);

    uint64_t total = 0, mapped = 0, kern = 0, user = 0;
    std::vector<std::pair<uint64_t, uint64_t>> pairs;
    for (ULONG ri = 0; ri < r->RangeCount; ++ri) {
        ULONG_PTR base = r->Ranges[ri].BasePfn, count = r->Ranges[ri].PageCount;
        printf("range %lu: base=%llx count=%llu\n", ri, (unsigned long long)base, (unsigned long long)count);
        total += count;
        for (ULONG_PTR pfn = base; pfn < base + count; pfn += 4096) {
            uint32_t n = (uint32_t)std::min<ULONG_PTR>(4096, base + count - pfn);
            size_t len = 192 + (size_t)n * 24;
            std::vector<uint8_t> req(len, 0);
            PF_REQUEST* q = (PF_REQUEST*)req.data();
            q->Version = 1; q->RequestFlags = 1; q->PfnCount = n;
            for (uint32_t i = 0; i < n; ++i) q->PageData[i].PageFrameIndex = pfn + i;
            ULONG rr = 0;
            NTSTATUS s2 = spf(6, req.data(), (ULONG)req.size(), &rr);
            if (s2 < 0) { printf("pfn query %llx failed %08lx\n", (unsigned long long)pfn, (unsigned long)s2); break; }
            for (uint32_t i = 0; i < n; ++i) {
                uint64_t va = (uint64_t)q->PageData[i].u2.VirtualAddress;
                if (!va) continue;
                ++mapped;
                if (va >= 0xFFFF800000000000ULL) ++kern; else ++user;
                if (pairs.size() < 100) pairs.emplace_back(va, (uint64_t)q->PageData[i].PageFrameIndex << 12);
            }
        }
    }
    printf("pfns=%llu mapped=%llu kernelva=%llu userva=%llu\n",
           (unsigned long long)total, (unsigned long long)mapped,
           (unsigned long long)kern, (unsigned long long)user);
    for (auto& p : pairs) printf("  va=%016llx pa=%llx\n", (unsigned long long)p.first, (unsigned long long)p.second);

    LPVOID bases[4] = {}; DWORD need = 0;
    if (EnumDeviceDrivers(bases, sizeof(bases), &need) && bases[0]) {
        uint64_t nt = (uint64_t)bases[0];
        printf("ntoskrnl va=%llx\n", (unsigned long long)nt);
        bool found = false;
        for (auto& p : pairs) if (p.first == (nt & ~0xFFFULL)) found = true;
        printf("ntoskrnl page in first 100 map entries: %d\n", (int)found);
    }
    return 0;
}
