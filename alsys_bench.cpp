#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <vector>

static constexpr DWORD IO_READ = 0x9C402618;

int main() {
    HANDLE h = CreateFileW(L"\\\\.\\ALSysIO", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { printf("open fail %lu\n", GetLastError()); return 1; }
    std::vector<uint8_t> buf(0x1000);
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);

    for (int iter = 0; iter < 2; ++iter) {
        int n = iter ? 20000 : 20000;
        uint32_t sz = iter ? 4 : 0x1000;
        int okcount = 0;
        uint32_t first = 0;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < n; ++i) {
            struct { uint64_t pa; uint32_t size; uint32_t pad; } req = { 0x1000, sz, 0 };
            DWORD ret = 0;
            if (DeviceIoControl(h, IO_READ, &req, sizeof(req), buf.data(), sz, &ret, nullptr) &&
                ret == sz) ++okcount;
            first = *(uint32_t*)buf.data();
        }
        QueryPerformanceCounter(&b);
        double s = (double)(b.QuadPart - a.QuadPart) / f.QuadPart;
        printf("size=%u n=%d ok=%d first=%08x total=%.3fs per-op=%.1fus throughput=%.1f MB/s\n",
               sz, n, okcount, first, s, s * 1e6 / n, n * (sz / 1024.0) / s / 1024.0);
    }
    CloseHandle(h);
    return 0;
}
