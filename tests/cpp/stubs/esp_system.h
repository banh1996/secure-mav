#pragma once
#include <stdint.h>
#include <stddef.h>
// Deterministic fixture RNG. This header is ONLY on the native test include path.
inline uint32_t esp_random() { static uint32_t s=9; s^=s<<13; s^=s>>17; s^=s<<5; return s; }
inline void esp_fill_random(void* p,size_t n) { auto b=(uint8_t*)p; while(n--) *b++=uint8_t(esp_random()); }
