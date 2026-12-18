# Third-Party Licenses & Attributions

## Project Hive (Core & Fabric)
- License: MIT License (see `LICENSE`)
- Scope: Java 21 control plane, C++20 `hive-engine` core (`native/core/`), AF_UNIX IPC framing, and integration tests.

## Cryptographic Primitives (C++20 `native/core/hmac_sha256.cpp`)
- Algorithms: RFC 6234 (SHA-256) and RFC 2104 (HMAC-SHA256) implemented cleanly from public IETF specifications with zero external dependencies, verified against RFC 4231 test vectors.

## Hyprland Layout & Bezier Math (`native/layout/`)
- Upstream: Hyprland (`hyprwm/Hyprland`, https://github.com/hyprwm/Hyprland)
- License: BSD-3-Clause
- Scope: Dwindle BSP tiling, Master-stack layout, and `CBezierCurve` cubic-Bézier timing math adapted into an OS-agnostic C++20 static library (`hive_layout`).
- Attribution & Conditions (BSD-3-Clause):
  1. Redistributions of source code must retain the upstream copyright notice, this list of conditions, and the disclaimer below.
  2. Redistributions in binary form must reproduce the upstream copyright notice, this list of conditions, and the disclaimer in documentation and/or other materials provided with the distribution.
  3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
  - Disclaimer: This software is provided "as is", without any express or implied warranties of merchantability or fitness for a particular purpose, and the copyright holders and contributors are not liable for any direct, indirect, incidental, special, exemplary, or consequential damages.
- Trademark & Endorsement Notice: Project Hive adapts only the pure layout and cubic-Bézier algorithms into an independent, OS-agnostic library. Project Hive is not affiliated with, endorsed by, or sponsored by Hyprland or its contributors, and makes no use of Hyprland trademarks.
