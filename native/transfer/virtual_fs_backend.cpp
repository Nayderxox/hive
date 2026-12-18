#include "virtual_fs_backend.hpp"
#include "virtual_file_stub.hpp"

namespace hive::transfer {

const char* stub_state_name(StubState state) {
    switch (state) {
        case StubState::kStubReady:
            return "stub_ready";
        case StubState::kHydrating:
            return "hydrating";
        case StubState::kHydrated:
            return "hydrated";
        case StubState::kEvicted:
            return "evicted";
        case StubState::kError:
            return "error";
    }
    return "unknown";
}

}  // namespace hive::transfer
