# pixelated gost builds

`master` = everything we run: upstream go-gost/x v0.15.2 + our changes.
Rebuild any binary with `pixelated-build/build.sh <ref>` (see the script header).

| Tag / ref | What | Binary | Verified |
|---|---|---|---|
| `v0.15.2` (7f72a81) | upstream, no changes | (none; fleet once ran stock `gost` 3.0.0-rc8, a different, older build) | - |
| `prod-sticky-retry` (bcdffaa) | sticky egress routing + relay retry/circuit-breaker | `gost_sticky_retry` (amd64, sha256 `76aef843765a2f8f...`), `gost_arm_sticky_retry` | amd64 rebuilt byte-identical 2026-12-13 |
| `lowmem-v1` (6b5962c) | + smux WriteBuffers: drop 64KB per-session send buffer | canary only (`gost_sticky_retry_lowmem`, sha256 `66f36381...`) | |
| `lowmem-v2` (32d1dfb) | + pipe waits for data with a 2KB buffer when idle | canary only (`gost_sticky_retry_lowmem2`, sha256 `5c195798...`) | |

Usage: clone this repo somewhere other than /root/gostbuild, then e.g.
`sudo bash pixelated-build/build.sh prod-sticky-retry`.
