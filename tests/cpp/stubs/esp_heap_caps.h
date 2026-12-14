#pragma once
#include <cstdlib>
#define MALLOC_CAP_DMA 1
#define MALLOC_CAP_32BIT 2
inline void* heap_caps_malloc(size_t n,int) { return malloc(n); }
