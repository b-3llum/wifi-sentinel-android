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
produced the sample. `gateway_mac` is null here due to unrooted-Android limits.
Detection-only across the suite: no deauth, no beacon/rogue-AP transmission.

Detection and analysis only. It reads scan results and sends ordinary client probes
(DNS, ping, TCP connects, service discovery, an HTTPS fetch) after you join a network. It never transmits raw
frames, deauths, or stands up a rogue AP.

## Build

Open the folder in **Android Studio** (Koala / 2024.1+), let it sync, and Run on a device
(emulators have no real Wi-Fi). Gradle 8.9, AGP 8.7, Kotlin 2.0, Compose, minSdk 26.

From the command line (JDK 17, Android SDK platform-35 + build-tools 35.0.0, and a
`local.properties` with `sdk.dir=`): `./gradlew assembleDebug`. A prebuilt debug APK is
attached to each [release](https://github.com/b-3llum/wifi-sentinel-android/releases).

## What it measures

Every probe is bound to the Wi-Fi network, so mobile data cannot answer in its place. A
value that could not be measured is left empty, never recorded as "no".

**Tier 1, local (works behind a login page)**

| Probe | Columns |
|---|---|
| Client isolation: TCP 80/445/5353 and ping to own IP -1 and +1 | `peers_probed`, `peer_replied` |
| Gateway services: mDNS, LLMNR, SSDP, TCP 22/53/80 | `gw_mdns_replied`, `gw_llmnr_replied`, `gw_ssdp_replied`, `gw_service_names`, `gw_port_*` |
| Gateway fingerprint: reply TTL | `gw_ttl`, `gw_ttl_class` |
| IPv6 prefix received from the router | `ipv6_ra_prefix_type` |
| Packet-size slope, 64 vs 1400 bytes, to the gateway | `gw_rtt_byte_slope_us_per_kb` |
| DNS rewriting, gateway round trip | `dns_hijack`, `dns_wildcard`, `rtt_gateway_ms` |

**Tier 2, needs internet**: captive portal, public IP and ASN, private hop count, WAN round
trip, jitter and packet-size slope, TLS validation.

`peer_replied = 0` is weak evidence: isolation may be on, or nobody may hold that address.

## Schema

`model/Schema.kt` extends `ws-core/src/schema.rs`. The shared fields keep the same JSON keys and
enum values, so `samples.jsonl` still parses in the Rust and macOS tools, which ignore the new
fields until they are ported. The CSV has extra columns, so it goes to `samples_v2.csv`.

`detect/Rules.kt` mirrors `ws-core/src/rules.rs`, with one difference to port back: while a login
page is active, DNS and TLS interception is reported as `PORTAL_INTERCEPT` instead of forcing
ROGUE, because honest login pages do the same.

**For training**, drop `verdict`, `score` and `evidence_codes` (they come from our own rules) and
the identifiers (`ssid`, `bssid`, `gateway_ip`, `public_ip`). Split by `venue_id`.

## Use

1. Grant location (Android needs it to read SSID/BSSID).
2. Join the network to characterise and press **Run probe**. Then set Label, Venue and Venue ID (plus
   the attack setup for Rogue) and confirm the auto-filled SSID/BSSID/Security. Switching networks
   clears the label, so an old one cannot be saved with new measurements.
3. Read the on-device verdict (LEGIT / SUSPICIOUS / ROGUE) with per-finding evidence.
   `[sound]` findings are provable hard rules (TLS MITM, DNS rewriting).
4. **Save sample** → `…/Android/data/com.ureca.wifisentinel/files/wifi-sentinel-data/`
   `samples.jsonl` + `samples_v2.csv`. Pull with `adb pull` and merge with the Mac data.

## Android limits (documented for the write-up)

- `ACCESS_FINE_LOCATION` + location services ON are required for SSID/BSSID.
- TTL, packet size and `wan_hops` use the system `ping` tool. If the phone's kernel refuses to
  tie it to Wi-Fi and mobile data is the default route, those columns are left empty.
- Raw TCP window and option order, IP ID, sending an IPv6 Router Solicitation, and the RA's M/O
  flags need root, so they are not collected.
- Keep `targetSdk` at 36 or lower, or request `ACCESS_LOCAL_NETWORK`: from SDK 37 Android blocks
  local probes without it.
- `gateway_mac` is not readable from the ARP table on an unrooted device (left null).
- Probes reach `ipinfo.io`, `connectivitycheck.gstatic.com`, `1.1.1.1` and your pinned host.
  No personal data is sent. A saved sample records your network's router/DNS details — scrub
  before sharing.
