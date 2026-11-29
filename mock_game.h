#pragma once
#include <cstdint>

struct GameState {
    uint32_t magic;
    uint32_t health;
    float x, y, z;
    float yaw, pitch;
    uint32_t tick;
};

constexpr uint32_t GAME_MAGIC = 0x47414D45; // 'GAME'
