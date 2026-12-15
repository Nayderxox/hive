# Third-Party Licenses & Attributions

## Project Hive (Core & Fabric)
- License: MIT License (see `LICENSE`)
- Scope: Java 21 control plane, C++20 `hive-engine` core (`native/core/`), AF_UNIX IPC framing, and integration tests.

## Cryptographic Primitives (C++20 `native/core/hmac_sha256.cpp`)
- Algorithms: RFC 6234 (SHA-256) and RFC 2104 (HMAC-SHA256) implemented cleanly from public IETF specifications with zero external dependencies, verified against RFC 4231 test vectors.

## Hyprland Layout & Bezier Math (Reserved for Phase 4 — `native/layout/`)
- Upstream: Hyprland (`hyprwm/Hyprland`)
- License: BSD-3-Clause
- Scope: Dwindle/Master tiling layout and `CBezierCurve` math adapted into an OS-agnostic C++20 library in Phase 4.
