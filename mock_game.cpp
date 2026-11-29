#include <windows.h>
#include <cstdio>
#include <cwchar>
#include "mock_game.h"

static void state_path(wchar_t* out, DWORD cch) {
    GetModuleFileNameW(nullptr, out, cch);
    wchar_t* slash = wcsrchr(out, L'\\');
    if (slash) wcscpy_s(slash + 1, (size_t)(out + cch - slash - 1), L"mock_state.txt");
}

int main() {
    GameState* g = (GameState*)VirtualAlloc(nullptr, 0x1000,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g) return 1;

    g->magic = GAME_MAGIC;
    g->health = 100;
    g->x = 10.0f; g->y = 20.0f; g->z = 30.0f;
    g->yaw = 90.0f; g->pitch = 0.0f;
    g->tick = 0;

    wchar_t path[MAX_PATH];
    state_path(path, MAX_PATH);
    FILE* f = nullptr;
    _wfopen_s(&f, path, L"w");
    if (f) {
        fprintf(f, "%p %lu\n", (void*)g, GetCurrentProcessId());
        fclose(f);
    }

    printf("mock_game pid=%lu state=%p magic=%08x health=%u\n",
           GetCurrentProcessId(), (void*)g, g->magic, g->health);
    fflush(stdout);

    uint32_t last_health = g->health;
    uint32_t last_tick = g->tick;
    for (;;) {
        if (g->health != last_health) {
            printf("health %u -> %u\n", last_health, g->health);
            fflush(stdout);
            last_health = g->health;
        }
        g->tick++;
        if ((g->tick & 31) == 0 && g->tick != last_tick) {
            last_tick = g->tick;
        }
        Sleep(100);
    }
}
