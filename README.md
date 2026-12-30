# Wi-Fi Sentinel (Android collector)

> Part of the [**Wireless Scope suite**](https://github.com/b-3llum/wireless-scope-suite).

The real-target front end for the UReCA study: an **unrooted-phone** collector and
on-device detector for Evil Twin / Rogue AP attacks. It mirrors the macOS `wireless-scope`
tool so both write **one comparable dataset** — the project's first contribution.

## Part of the Wireless Scope suite

Three client-side Evil Twin / Rogue AP detectors for the UReCA study (PSU), sharing one
append-only dataset (`samples.jsonl` + `samples.csv`; on-device under app storage, `adb
pull` to merge) and one detection core (feature schema + hybrid expert-system rules +
RAIM), ported per platform so their samples merge into one comparable dataset:

| Repo | What it is | `collector` |
|------|------------|-------------|
| [wireless-scope](https://github.com/b-3llum/wireless-scope) | Rust core (`ws-core`) + egui GUI; live serial (Cardputer), probe engine, 2D/3D/graph/RAIM views | `mac` |
| [wireless-scope-mac](https://github.com/b-3llum/wireless-scope-mac) | Native macOS / SwiftUI; CoreWLAN live readout | `mac-swift` |
| **[wifi-sentinel-android](https://github.com/b-3llum/wifi-sentinel-android)** *(this repo)* | Kotlin / Compose; unrooted phone (the real target) | `android` |
| [pocket-claude](https://github.com/b-3llum/pocket-claude) | M5 Cardputer firmware — companion device read over USB serial; also an on-device Claude chat client | — |

Schema and rules are kept in lockstep across the three (same snake_case JSON keys, enum
wire values, rule codes/weights/thresholds) so a verdict is identical whatever collector
produced the sample. `wan_hops`/`gateway_mac` are null here due to unrooted-Android limits.
Detection-only across the suite: no deauth, no beacon/rogue-AP transmission.

Detection and analysis only. It reads scan results and sends ordinary client probes
(DNS, a TCP connect, an HTTPS fetch) after you join a network. It never transmits raw
frames, deauths, or stands up a rogue AP.

## Build

Open the folder in **Android Studio** (Koala / 2024.1+), let it sync, and Run on a device
(emulators have no real Wi-Fi). Gradle 8.9, AGP 8.7, Kotlin 2.0, Compose, minSdk 26.

From the command line (JDK 17, Android SDK platform-35 + build-tools 35.0.0, and a
`local.properties` with `sdk.dir=`): `./gradlew assembleDebug`. A prebuilt debug APK is
attached to each [release](https://github.com/b-3llum/wifi-sentinel-android/releases).

## Schema parity — the point of this app

`model/Schema.kt` is a field-for-field mirror of `ws-core/src/schema.rs`: same JSON
(snake_case) keys and enum values, so a `samples.jsonl` line from the phone parses in the
Rust tooling and merges with the macOS output. `detect/Rules.kt` mirrors `ws-core/src/rules.rs`
(same codes, weights, thresholds) so the phone runs the same hybrid expert system offline.
**Keep the two in lockstep** when either changes.

## Use

1. Grant location (Android needs it to read SSID/BSSID).
2. Join the network to characterise, set Label / Venue, confirm the auto-filled SSID/BSSID/Security.
3. **Run probe** → on-device verdict (LEGIT / SUSPICIOUS / ROGUE) with per-finding evidence.
   `[sound]` findings are provable hard rules (TLS MITM, DNS rewriting).
4. **Save sample** → `…/Android/data/com.ureca.wifisentinel/files/wifi-sentinel-data/`
   `samples.jsonl` + `samples.csv`. Pull with `adb pull` and merge with the Mac data.

## Android limits (documented for the write-up)

- `ACCESS_FINE_LOCATION` + location services ON are required for SSID/BSSID.
- `wan_hops` (leading private/CGNAT hops) needs traceroute — not possible unrooted without a
  `VpnService` TUN, so it is left null here (the macOS collector fills it). Field kept for parity.
- `gateway_mac` is not readable from the ARP table on an unrooted device (left null).
- Probes reach `ipinfo.io`, `connectivitycheck.gstatic.com`, `1.1.1.1` and your pinned host.
  No personal data is sent. A saved sample records your network's router/DNS details — scrub
  before sharing.
