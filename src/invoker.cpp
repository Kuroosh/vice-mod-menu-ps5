#include "invoker.hpp"
#include "injector.hpp"
#include "cave_ipc.hpp"
#include <unistd.h>
#include <stddef.h>

namespace Invoker {

namespace {

bool SubmitRpc(uint32_t cmd, uint64_t targetAddr, uint32_t argCount, const uint64_t* args, uint64_t outRet[4]) {
    const auto& t = Injector::GetTarget();
    if (!Injector::IsReady() || !t.sharedAddr) {
        return false;
    }

    CaveIpc::RpcBlock cur{};
    const uint64_t rpcAddr = t.sharedAddr + offsetof(CaveIpc::SharedState, rpc);
    if (!Injector::ReadMem(rpcAddr, &cur, sizeof(cur))) {
        return false;
    }

    // Wait briefly if a previous RPC is still finishing on the game thread.
    for (int i = 0; i < 500 && cur.pending != CaveIpc::RPC_NONE; ++i) {
        usleep(200);
        if (!Injector::ReadMem(rpcAddr, &cur, sizeof(cur))) {
            return false;
        }
    }
    if (cur.pending != CaveIpc::RPC_NONE) {
        return false;
    }

    CaveIpc::RpcBlock req{};
    req.pending    = CaveIpc::RPC_NONE;
    req.seq        = cur.seq;
    req.targetAddr = targetAddr;
    req.argCount   = argCount > CaveIpc::kMaxRpcArgs ? CaveIpc::kMaxRpcArgs : argCount;
    for (uint32_t i = 0; i < req.argCount; ++i) {
        req.args[i] = args ? args[i] : 0;
    }

    // Write payload before arming `pending`.
    if (!Injector::WriteMem(rpcAddr + offsetof(CaveIpc::RpcBlock, targetAddr),
                            &req.targetAddr,
                            sizeof(req) - offsetof(CaveIpc::RpcBlock, targetAddr))) {
        return false;
    }
    if (!Injector::WriteValue<uint32_t>(rpcAddr + offsetof(CaveIpc::RpcBlock, pending), cmd)) {
        return false;
    }

    // Wait for the PadReadState hook on the game's main thread to execute the request.
    for (int i = 0; i < 2500; ++i) {
        usleep(200);
        CaveIpc::RpcBlock resp{};
        if (!Injector::ReadMem(rpcAddr, &resp, sizeof(resp))) {
            return false;
        }
        if (resp.pending == CaveIpc::RPC_NONE && resp.seq != cur.seq) {
            if (outRet) {
                for (int r = 0; r < 4; ++r) {
                    outRet[r] = resp.ret[r];
                }
            }
            return true;
        }
    }
    return false;
}

} // namespace

bool HasScriptThread() {
    const auto& t = Injector::GetTarget();
    if (!Injector::IsReady() || !t.sharedAddr) {
        return false;
    }
    uint32_t ready = 0;
    if (!Injector::ReadValue(t.sharedAddr + offsetof(CaveIpc::SharedState, scrThreadReady), ready)) {
        return false;
    }
    return ready != 0;
}

bool DispatchNative(uint64_t handlerRva, uint32_t slotCount, const uint64_t* slots, uint64_t outRet[4]) {
    const auto& t = Injector::GetTarget();
    if (!Injector::IsReady() || handlerRva == 0 || !HasScriptThread()) {
        return false;
    }
    return SubmitRpc(CaveIpc::RPC_NATIVE, t.ebootBase + handlerRva, slotCount, slots, outRet);
}

uint64_t CallEngine(uint64_t fnRva, uint64_t a0, uint64_t a1, uint64_t a2,
                    uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {
    const auto& t = Injector::GetTarget();
    if (!Injector::IsReady() || fnRva == 0) {
        return 0;
    }
    return CallAbs(t.ebootBase + fnRva, a0, a1, a2, a3, a4, a5, a6, a7);
}

uint64_t CallAbs(uint64_t absAddr, uint64_t a0, uint64_t a1, uint64_t a2,
                 uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {
    if (!Injector::IsReady() || absAddr == 0) {
        return 0;
    }
    uint64_t args[8] = { a0, a1, a2, a3, a4, a5, a6, a7 };
    uint64_t ret[4]  = {};
    if (!SubmitRpc(CaveIpc::RPC_ENGINE, absAddr, 8, args, ret)) {
        return 0;
    }
    return ret[0];
}

} // namespace Invoker
