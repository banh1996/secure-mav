#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define DRAM_ATTR
#define IRAM_ATTR
#define RTC_DATA_ATTR
struct TestSerial { template<typename... A> void printf(const char*, A...) {} void println(const char*) {} };
static TestSerial Serial;
