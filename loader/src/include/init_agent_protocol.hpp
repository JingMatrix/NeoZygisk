#pragma once

#include <cstdint>

// Versioned datagram protocol between the resident init agent and monitor.
namespace init_agent {
constexpr uint32_t kMagic = 0x4e5a4941;  // NZIA
constexpr uint16_t kVersion = 3;
constexpr char kSocketName[] = "/init_events";
enum EventKind : uint16_t {
    BeforeExec = 1,
    ChildReaped = 2,
};
enum Control : uint8_t { Proceed = 0 };

struct Event {
    uint32_t magic;
    uint16_t version;
    uint16_t kind;
    int32_t pid;
    int32_t status;
    char path[128];
};
static_assert(sizeof(Event) == 144);

}  // namespace init_agent
