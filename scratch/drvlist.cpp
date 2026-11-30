#include <windows.h>
#include <psapi.h>
#include <cstdio>
#include <vector>

int main() {
    DWORD needed = 0;
    EnumDeviceDrivers(nullptr, 0, &needed);
    std::vector<LPVOID> bases(needed / sizeof(LPVOID) + 8);
    if (!EnumDeviceDrivers(bases.data(), (DWORD)(bases.size() * sizeof(LPVOID)), &needed)) return 1;
    size_t count = needed / sizeof(LPVOID);
    for (size_t i = 0; i < count; ++i) {
        wchar_t name[MAX_PATH] = {};
        if (!GetDeviceDriverBaseNameW(bases[i], name, MAX_PATH)) continue;
        bool interesting = false;
        size_t len = wcslen(name);
        if (len == 8 && name[0] >= 'a' && name[0] <= 'z') {
            interesting = true;
            for (size_t j = 0; j < len; ++j)
                if (!((name[j] >= 'a' && name[j] <= 'z') || (name[j] >= '0' && name[j] <= '9'))) interesting = false;
        }
        if (wcsstr(name, L"ALSys") || wcsstr(name, L"alsys") || interesting)
            wprintf(L"%p  %s\n", bases[i], name);
    }
    printf("total modules=%zu\n", count);
    return 0;
}
