// embedded.cpp - 唯一 include src\gen_hook.h 的地方（见 embedded.h 的说明）
#include "embedded.h"

#include "gen_hook.h"

namespace fk {

Embed EmbedHookDll(bool x64) {
    if (x64) return {kHookDll64, kHookDll64Size};
    return {kHookDll, kHookDllSize};
}

Embed EmbedInjector(bool x64) {
    if (x64) return {kInjectExe64, kInjectExe64Size};
    return {kInjectExe, kInjectExeSize};
}

Embed EmbedPowerHook(bool x64) {
    if (x64) return {kPowerHook64, kPowerHook64Size};
    return {kPowerHook, kPowerHookSize};
}

Embed EmbedPowerGate() { return {kPowerGate, kPowerGateSize}; }

} // namespace fk
