#pragma once
#include <stdint.h>
#include <string.h>
#include "natives.hpp"

namespace Invoker {

// Returns true only when a real RAGE scrThread context is active for script natives.
bool HasScriptThread();

// Dispatches a native handler on the game's main thread using the shared cave RPC mailbox.
bool DispatchNative(uint64_t handlerRva, uint32_t slotCount, const uint64_t* slots, uint64_t outRet[4]);

// Executes an arbitrary engine function (up to 8 arguments) on the game's main thread.
uint64_t CallEngine(uint64_t fnRva, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0,
                    uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0,
                    uint64_t a6 = 0, uint64_t a7 = 0);

// Executes an absolute target address (up to 8 arguments) on the game's main thread.
uint64_t CallAbs(uint64_t absAddr, uint64_t a0 = 0, uint64_t a1 = 0, uint64_t a2 = 0,
                 uint64_t a3 = 0, uint64_t a4 = 0, uint64_t a5 = 0,
                 uint64_t a6 = 0, uint64_t a7 = 0);

namespace detail {

template <typename T> struct remove_cvref { using type = T; };
template <typename T> struct remove_cvref<const T> : remove_cvref<T> {};
template <typename T> struct remove_cvref<volatile T> : remove_cvref<T> {};
template <typename T> struct remove_cvref<T&> : remove_cvref<T> {};
template <typename T> struct remove_cvref<T&&> : remove_cvref<T> {};
template <typename T> using decay_t = typename remove_cvref<T>::type;

template <typename T, typename U> constexpr bool is_same_v = false;
template <typename T> constexpr bool is_same_v<T, T> = true;

template <typename T>
inline void PushArg(uint64_t* slots, uint32_t& idx, T val) {
    using D = decay_t<T>;
    if constexpr (is_same_v<D, ViceNatives::Entity>) {
        slots[idx++] = val.lo;
        slots[idx++] = val.hi;
    } else if constexpr (is_same_v<D, ViceNatives::Vector3>) {
        uint64_t lo = 0;
        uint64_t hi = 0;
        memcpy(&lo, &val.x, 8);
        memcpy(&hi, &val.z, 8);
        slots[idx++] = lo;
        slots[idx++] = hi;
    } else if constexpr (is_same_v<D, float>) {
        uint32_t bits = 0;
        memcpy(&bits, &val, sizeof(bits));
        slots[idx++] = static_cast<uint64_t>(bits);
    } else if constexpr (__is_integral(D) || __is_enum(D)) {
        slots[idx++] = static_cast<uint64_t>(val);
    } else if constexpr (__is_pointer(D)) {
        slots[idx++] = reinterpret_cast<uint64_t>(val);
    } else {
        uint64_t raw = 0;
        memcpy(&raw, &val, sizeof(val) < sizeof(raw) ? sizeof(val) : sizeof(raw));
        slots[idx++] = raw;
    }
}

template <typename R>
inline R UnpackRet(const uint64_t ret[4]) {
    if constexpr (is_same_v<R, void>) {
        return;
    } else if constexpr (is_same_v<R, ViceNatives::Entity>) {
        return ViceNatives::Entity{ ret[0], ret[1] };
    } else if constexpr (is_same_v<R, ViceNatives::Vector3>) {
        ViceNatives::Vector3 v{};
        memcpy(&v.x, &ret[0], 8);
        memcpy(&v.z, &ret[1], 8);
        return v;
    } else if constexpr (is_same_v<R, float>) {
        uint32_t bits = static_cast<uint32_t>(ret[0] & 0xFFFFFFFFULL);
        float f = 0.0f;
        memcpy(&f, &bits, sizeof(f));
        return f;
    } else if constexpr (__is_integral(R)) {
        return static_cast<R>(ret[0]);
    } else {
        R out{};
        memcpy(&out, ret, sizeof(R));
        return out;
    }
}

} // namespace detail
} // namespace Invoker

namespace ViceNatives {

template <typename R, typename... Args>
R InvokeNative(uint64_t, uint64_t handlerRva, Args... args) {
    uint64_t slots[16] = {};
    uint32_t idx = 0;
    (Invoker::detail::PushArg(slots, idx, args), ...);

    uint64_t ret[4] = {};
    Invoker::DispatchNative(handlerRva, idx, slots, ret);
    return Invoker::detail::UnpackRet<R>(ret);
}

} // namespace ViceNatives
