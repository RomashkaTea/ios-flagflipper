# Vendored Terminus components

This directory contains FlagFlipper's vendored Terminus kernel read/write
backend for iOS 27. The sources are synced with upstream Terminus main commit
`b13ceb9`, which resolves kernel addresses, ANE carrier geometry / HWX layouts
and the RemoteCall layout at runtime from the exact kernelcache and live
hardware state. There is no device-profile table and no separate kernelcache
patchfinder.

FlagFlipper adds:

- `krw/sandbox_token.{h,m}` — issues read-write sandbox extension tokens for
  `/` and `/private/var` through the live pid-hash -> proc -> proc_ro -> ucred
  -> label -> sandbox graph, then releases the temporary extension record. The
  approach is adapted from the enhanced Terminus integration in
  [34306/FilzaJailed27](https://github.com/34306/FilzaJailed27) (GPL-3.0).
- `App/TerminusBridge.{h,m}` — device gating, sandbox token caching, the
  Lara/APFS kernel hooks, and temporary kernel sessions for APFS ownership
  changes.

Contents:

- `krw/` — Terminus KRW API, ANE/socket carriers, transport, target plan,
  HWX layout parsing and sandbox token issuance
- `kaslr/` — freed-page KASLR resolver and kernelcache layout derivation
- `libgrabkernel2/` — Alfie CG's exact-build kernelcache downloader (MIT) with
  FlagFlipper's multi-candidate download / error-capture additions
- `partial/` — Dhinak G's partial ZIP reader (MIT)
- `resources/` — the required `.hwx` ANE carrier templates
- `LICENSE.txt` — GNU General Public License v3.0 with Terminus exceptions
- `README.md` — upstream Terminus readme

Terminus is licensed under GPL-3.0 with exceptions. FlagFlipper is AGPL-3.0;
GPLv3 section 13 permits combining these works. Upstream credits and license
texts are retained here and in the repository root.
