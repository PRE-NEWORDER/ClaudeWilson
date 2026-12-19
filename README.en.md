<p align="center">
  <img src="app/res/drawable/icon.png" width="112" alt="ClaudeWilson">
</p>

# ClaudeWilson

**Android 13–17 environment alignment & risk-observation workbench for Claude / ChatGPT**

ClaudeWilson is an offline, reversible Android workbench: it gates launches upfront, aligns region, SIM, locale, timezone, GPS, device profile, and a default-OFF IPv6 watchdog in one pass, and cloaks modern proxy cores inside the target process — paired with a fail-closed Bodyguard and a read-only staging diagnostic ledger. Everything locally alignable reverts without reboot; server-side boundaries are labelled honestly.

<p align="center">
  <a href="README.md">简体中文</a> ·
  <a href="README.en.md"><b>English</b></a> ·
  <a href="https://dontflashatnight.github.io/ClaudeWilson/"><b>Live Interactive UX Website</b></a>
</p>

<p align="center">
  <img src="docs/App_Preview/preview.png" width="920" alt="ClaudeWilson 5-screen feature overview">
</p>

<p align="center">
  <a href="https://dontflashatnight.github.io/ClaudeWilson/join/">
    <img src="docs/App_Preview/x-group-en.svg" width="580" alt="Join ClaudeWilson X Community Chat">
  </a>
</p>

---

## Contents

**Part I — User guide** (no code knowledge required)

- [What it solves](#what-it-solves)
- [30-second start](#30-second-start)
- [Before you start](#before-you-start)
- [Temporary root](#temporary-root-optional)
- [Reading the screen](#reading-the-screen)
- [Region switch and restore](#region-switch-and-restore)
- [Network check](#network-check)
- [Data cleanup and local identity](#data-cleanup-and-local-identity)
- [FAQ](#faq)
- [Privacy and boundaries](#privacy-and-boundaries)
- [Community](#community)
- [License](#license)

**Part II — Engineering notes** (Java / shell assumed)

- [Design constraints](#design-constraints)
- [Code map](#code-map)
- [One scan](#one-scan)
- [Target model](#target-model)
- [Privileged channels](#privileged-channels)
- [Region transaction](#region-transaction)
- [Data boundaries](#data-boundaries)
- [Build and test](#build-and-test)
- [Adding a target](#adding-a-target)
- [Known limits](#known-limits)

---

# Part I — User guide

## What it solves

Claude and ChatGPT read a lot more than your IP:

- system timezone, language and `persist.sys.timezone`;
- SIM MCC/MNC, country, carrier and the visited network;
- device model, fingerprint, build id and region tag;
- values read inside the target process, such as AID, installation ids and SDK device ids;
- the target's location: the region centre and its precision under fine/coarse permission;
- VPN, DNS, IPv6, UDP and the actual egress.

When those values contradict each other, the client environment is inconsistent. ClaudeWilson does two things:

1. **Observe** what the target would see, not just what system properties say.
2. **Align** a self-consistent set for a region, and put the original values back when the region is switched off.

It never launches the target, and it never uploads the result.

## 30-second start

1. Install the APK and open ClaudeWilson.
2. Grant **root** or **Shizuku** (next section).
3. For in-process hooks, enable ClaudeWilson in Vector and add Claude / ChatGPT to its scope.
4. Pick the target at the top: **Claude** or **ChatGPT**.
5. Read the actual values in **Persona space**, then pick a region in **Region switch**.
6. Wait for the app to finish. For in-process values, close the target from recents and open it normally.
7. To stop simulating, tap the `✕` at the left of the region row and wait for the restore.

## Before you start

| Item | Requirement |
|---|---|
| OS | Android 13–17 (API 33–37) |
| Target | Claude or ChatGPT installed |
| Privileged channel | root (KernelSU / Magisk / APatch) **or** Shizuku |
| Hooks | root + Zygisk + Vector 2.x (LSPosed / Xposed module manager) |
| This app | `com.walter.claudewilson`; no `INTERNET` permission, zero target-dir residue |

### The two channels

| Capability | root | Shizuku (non-root) |
|---|---|---|
| System properties, package state, network state | ✓ | ✓ |
| Timezone, per-app locale for target/browser | ✓ | ✓ |
| Network egress probe | ✓ | ✓ |
| Target private directories, target self-check | ✓ | Partial (external self-check) |
| SIM MCC/MNC, SIM country, carrier | ✓ | ✗ |
| Model / build properties / region tag CSC | ✓ | ✗ |
| Vector in-process hooks | ✓ | ✗ (needs root + Zygisk) |

Shizuku alone can inspect and can change timezone and locale, but it **cannot** change SIM/build properties or load Vector into the target. Use root for full simulation.

KernelSU, first run:

1. Open KernelSU → Superuser and search for `ClaudeWilson`.
2. Turn on its **Superuser** switch.
3. If the switch is grey, open its App Profile, turn off **Unmount modules**, then come back.

On Magisk, grant root when prompted. A green `root` or cyan `Shizuku` at the top means the channel is ready.

Shizuku, first run: allow ClaudeWilson in the Shizuku app. If the header says "Shizuku not granted", tap the header or grant it manually in Shizuku.

## Temporary root (optional)

Temporary root grants UID 0 for **the current boot only**: a loader exploits a kernel bug, starts a root daemon, and late-loads a KernelSU kernel module. A reboot ends the session. It does not unlock the bootloader or flash a boot image.

> These are kernel exploits. They can panic, reboot, lose data, or trip Knox / risk checks. Use only on your own test device, back up first, and match model + firmware build + kernel exactly. Never try the "closest" build.

### Modern tools

- [DFRoot](https://github.com/diabl0w/DFRoot) — one-click CVE-2026-43284 DirtyFrag LKM loader; no bootloader unlock; SU-manager agnostic; Start on Boot and auto soft reboot.
- [Root My Galaxy](https://github.com/BuSung-dev/Root-My-Galaxy) — Samsung loader; per-model, per-firmware, per-kernel payloads; use only the exact build listed by the vendor.
- [DirtyFrag](https://github.com/mitschud/dirtyfrag) — CVE-2026-43284 page-cache write; deterministic; needs a KMI-matched kernel module; works with a locked bootloader.
- [DirtyFragX](https://github.com/dugongzi/DirtyFragX) — friendlier DirtyFrag wrapper / temporary-root build.
- [GhostLock](https://github.com/JoinChang/ghostlock-oneplus) — CVE-2026-43499 futex PI UAF; race-based; retries and kernel panics are normal; mainly OnePlus/OPPO/Xiaomi.
- [GhostLock App](https://github.com/YuKongA/ghostlock-app) — one-tap GhostLock runner.
- [GhostSam](https://github.com/snothin/GhostSam) — Samsung temporary-root tool combining GhostLock/DirtyFrag exploit chains.
- [GhostLock-Galaxy](https://github.com/wxxsfxyzm/GhostLock-Galaxy) — Samsung Galaxy GhostLock port.
- [CyberMeowfia](https://github.com/polygraphene/CyberMeowfia) — Galaxy S26 GhostLock port.
- [RootMyS24](https://github.com/NanoTurtle1145/root-my-s24) — CVE-2026-98260 POSIX CPU timer UAF; specific S24 / Z Flip6 builds on One UI 9 / listed kernels.
- [RootMyVivo](https://github.com/zenyxx-xd/RootMyVivo) — Adreno CVE-2025-21479 and ports; older 5.10/5.15 vivo/iQOO devices, not generic.
- [Root My Pixel](https://github.com/alex193a/Root-My-Pixel) — Pixel 6–11; upstream reports unreliable runs, sometimes 20+ attempts or a reboot.

Contrast:

- **DFRoot** is the simplest one-click DirtyFrag option; it is still a per-boot/replayable temporary root, not a bootloader unlock.
- This list covers temporary root only. Persistent root, Shizuku and `fastboot boot` are out of scope here.

### This device

No specific model, build number or fingerprint is recorded here. For temporary root, check the loader's model, firmware build and kernel requirements; if any one differs, do not run it.

If the device already has working root, temporary root is not needed.

### Using it with ClaudeWilson

1. Run the matching loader to get root for the current boot.
2. Grant `su` to ClaudeWilson in a KernelSU-compatible manager.
3. Confirm the app header shows green `root`.
4. For in-process hooks, install Vector + Zygisk and add Claude / ChatGPT to its scope.
5. A reboot removes temporary root; run the loader again. Do not treat it as persistent root.

If you only need diagnostics, timezone or per-app locale, use Shizuku instead of running a kernel exploit.

## Reading the screen

The order is fixed:

1. **Target & Preflight Gate**: switch between **Claude** and **ChatGPT** (diagnostic scope only, never launches a target); the preflight bar reports `Ready`, `Running Safely`, or `Blocked · N blockers` when restricted/drifted/leaking.
2. **Persona Space (6-Tile Workbench)**: 100+ regions with one-tap apply and `✕` rebootless revert across **SIM & Carrier**, **Locale & Timezone**, **GPS Map**, **Wi-Fi / BLE / Sensor spoofing**, **Device & IPv6 Policy** (persistent default-OFF with zero-polling `ip -6 monitor` kernel watchdog), and **Store & Account boundaries**. Tap any tile to open its bottom-sheet editor.
3. **Network & Modern Proxy-Core Stealth**: shell-side probe for VPN, egress region/ASN, residential vs datacenter, DNS (Fake-IP / TProxy / Private DNS bypass), IPv6 leak, UDP/QUIC parity, and target UID routing. In-process hooks dynamically discover TUN interfaces (`tun_flags` + `POINTOPOINT`) and generically sanitize `LinkProperties` IPv4/DNS/MTU/Routes, `VpnTransportInfo`, `NET_CAPABILITY_NOT_VPN`, and `NetworkInfo` across `sing-box (SFA)`, `mihomo / FlClash`, `v2rayNG / Xray`, `NekoBox`, `Surfboard`, `WireGuard / AmneziaWG`, `Tailscale`, `WARP`, and `NetProxy`.
4. **App Visibility (HMA Presets) & Staged Data Clean**: hide sensitive package groups (Root managers / Modern proxy clients / Detector apps / Custom ROMs) while preserving OAuth and Play Billing; clean caches lightly or perform multi-user deep resets.
5. **Target View (Guard / Ledger / 6D Diagnostics)**:
   - **Bodyguard (`Guard`)**: three modes — `OFF`, `OBSERVE` (record anomalies without interrupting), and fail-closed `BLOCK_KILL` (immediately kills and locks the target process if launched without an aligned persona or if an app update queries an unaudited signal outside the baseline). Includes a searchable Audited Baseline inspector (167 Claude / 154 ChatGPT signals), reversible user whitelist, 6-Gate inspector, and incident feed.
   - **Ledger (`Ledger`)**: read-only extraction of target staging caches (Sentry breadcrumbs/tags/envelopes, Datadog `last_view_event`, Bootstrap / Model / Statsig caches) and bodyguard HTTP response events persisted to local SQLite `ledger.db` with historical upload drift detection, collapsible cards, and one-tap Markdown export (zero target-dir residue).
   - **Diagnostics (`6D`)**: 2×3 health matrix across Stealth, Integrity, Network/Location, Identity Chain, Account/Session, and Permissions/Sensors.

The eye at the right of the title masks sensitive values (AID, SIM, model, fingerprint, IP, account ids). It only changes what is drawn; writes and verdicts are unaffected.

### Permission and location observations

**Target view** now has two read-only groups:

- **Permissions**: `permission.location.fine` / `coarse` / `background`, calendar, microphone,
  health, screen capture, Wi-Fi (`NEARBY_WIFI_DEVICES`), Bluetooth scan/connect, activity
  recognition and body sensors. Values are `granted`, `denied`, `not-requested` or `approximate`;
  `not-requested` is not a denial.
- **Location**: system location mode, provider list, target AppOps, mock status and the last
  target location request (from the target self-check's `location_served` / `location_last`).
  A `(mode off)` suffix means the system switch is off, so the provider list may be historical;
  `location.appops` needs root or Shizuku.

Ordinary permissions only expose manifest declarations. Whether the target was actually granted
them, and whether AppOps allows them, needs the shell channel; without it the row stays `—`,
never a fabricated "denied".

## Region switch and restore

### Applying a region

Tap the target country/region. The app will:

- disable timezone auto-detection and write the region's timezone;
- write the region's language (root uses the hook; Shizuku writes per-app locale for the target and browser);
- write SIM MCC/MNC, country, carrier and the visited network (root only);
- optionally write model/build properties (root only); the region tag CSC is a separate soft-reboot action, off by default;
- write the region centre into the persona; a target with fine location gets that point, coarse-only gets a 3 km grid;
- publish the same persona to the Vector module for the target's next start.

After it finishes, **close the target from recents and open it again** so the new values enter the target process.

### Closing the region

Tap the `✕` at the left of the region row. The app restores the baseline captured on the first apply:

- timezone and the auto-timezone switch;
- the three SIM properties and the carrier override;
- per-app locale for the target and the default browser;
- removes the Vector payload, so the next target start is no longer hooked.

**No phone reboot is needed.** After restoring, the app reads the timezone/SIM back and verifies them. If verification fails it shows `PARTIAL`, keeps the baseline, and a second `✕` tap can repair it.

### Two rules that surprise people

- **Changing region clears the current space's manual MCC/MNC and carrier overrides**, so the new region's defaults win. Re-tapping the *same* region keeps them.
- **The location switch is stored per space.** Turning it off only changes the next published persona; a running target must be restarted before it reads the system location again.
- A selected region is device-wide. The other target chip is dimmed until you tap `✕` and close the region.

### About the soft reboot

"Region tag/CSC" is a separate action. It rewrites `ro.product.*.name` and soft-reboots the framework (all apps exit; unlock again). It is not part of a normal region apply and is off by default. A normal region switch never needs it.

## Network check

Tap `scan`. The network card probes from the shell side:

- **VPN**: whether a VpnService is up, and its package;
- **IP exit**: the public IP and country;
- **line**: residential or datacenter IP;
- **DNS**: whether foreign domains resolve to fake-ip;
- **IPv6**: whether external IPv6 leaks;
- **UDP**: whether STUN / UDP egress matches TCP;
- **node**: whether target domains hit the proxy rules;
- **always-on VPN**: the system switch.

Notes:

- `scan` is read-only by itself. If a running VPN is detected, the same tap also performs basic fixes: disable IPv6, clear the system proxy, then re-check. With no VPN it only probes.
- Android 12+ always-on VPN cannot be written through `settings`; the app only reports the state. Use **VPN settings** to turn it on.
- `VPN up` only means a VPN is running; `always-on off` only means the system switch is off.
- If IP exit does not match the region, the node is in another country. Change the node, or select the node's country.
- `DNS unread` means one lookup failed; it is not a leak. Scan again; if it stays unread, check the VPN DNS.

## Data cleanup and local identity

### Clear data

**Data cleanup → clear data**:

- scans the target's internal/external directories for every Android user and lists the real paths in the confirmation dialog;
- stops the target;
- runs `pm clear` for every user that has the target installed;
- removes external `Android/data`, `media` and `obb` directories;
- reads back leftover file counts and only reports success when they are zero.

A privileged channel is required; root is the reliable path, while Shizuku may be denied
`pm clear` by the system and the app reports that failure.
It does not touch Google Play services, the Play Store or the browser. Site data for claude.ai / chatgpt.com inside a browser must be cleared in that browser.

**This is destructive and has no automatic backup.** The target will usually ask you to sign in again.

### Reset local identity

Tap `reset` on an identity item (**reset local identity**). The app stops the target and clears its local data so the next start mints new local ids.

- Requires **root**;
- clears login, sessions and cache;
- does not change the server account, subscription, Play Integrity, hCaptcha or Codex device keys;
- does **not** create a tar backup first — confirm you can lose the data.

## FAQ

**Can I use it with Shizuku but no root?**

Yes, with limits: diagnostics, timezone, per-app locale and network probes work; SIM, build properties, CSC and Vector hooks do not.

**The header says root is not granted.**

KernelSU does not show a Magisk-style prompt. Open KernelSU → Superuser, search `ClaudeWilson`, and turn the switch on. If it is grey, turn off **Unmount modules** in its App Profile first.

**I changed the region but the target did not change.**

The config is read on the target's next start. Fully close it from recents and open it again. On root, also confirm Vector has ClaudeWilson enabled and the target in scope.

**Do I need to reboot the phone?**

No. Region apply and close are runtime writes with read-back. Only the separate "region tag/CSC" action soft-reboots the framework.

**My carrier override disappeared after switching region.**

Intentional: a real region change clears the current space's manual MCC/MNC and carrier override so the new region's defaults apply. Re-tapping the same region keeps them.

**Does closing the region return to the original state?**

Yes. The first apply captures a baseline; `✕` returns to that baseline, not to the previous region. The baseline is captured on the first apply; a changed active SIM subscription refreshes only its SIM fields.

**`VPN up` but `always-on off` — normal?**

Yes. The first is a running VPN; the second is the system always-on switch. Android 12+ always-on must be enabled in system VPN settings.

**Why is `/system/bin/su` still on disk?**

It is not an old SuperSU leftover. KernelSU exposes `/data/adb/ksud` under the same inode as `/system/bin/su`; the control channel needs that entry point. `RootArtifactHooks` hides the file/command view inside the target, but raw native syscalls are outside that guarantee.

**Can it guarantee I will not be banned?**

No. It only reduces client-side contradictions. Server-side risk control, account behaviour, TEE, Play Integrity, hCaptcha and Codex device keys are outside its control.

**Does it read chats, tokens or accounts?**

No. The target model reads fixed file names, fixed keys and a limited set of identifiers; it does not read chat bodies, OAuth tokens, cookie values or passwords. Sensitive values can be masked in the UI.

**Does it work on iPhone?**

No. This is an Android tool.

## Privacy and boundaries

- The app has **no `INTERNET` permission**. Only when you tap `Scan` or enable IP Guard does the shell side contact the target domain's `/cdn-cgi/trace` (e.g. `claude.ai` / `chatgpt.com`) along with `ip.net.coffee` / `ipinfo` / `ip-api` / Google STUN.
- Results stay on the device: app-private files and `/data/local/tmp/claudewilson/`. No accounts, device identifiers or persona data are uploaded.
- Target diagnostics do not read tokens, cookie values, accounts or file contents; sensitive items are masked in UI/logs.
- Location simulation only constructs a fake fix inside the target process; it **never reads the device's real location**. Turning it off lets the target read the system location again.
- The app does not launch the target, does not modify system partitions, and does not forge integrity.
- Use only on devices you own for compatibility testing and environment diagnosis. Check the target's terms and local law yourself.

---

# Part II — Engineering notes

> This half assumes Java, Android shell and a basic build workflow. Users can stop here.

## Design constraints

The code is organised around four hard constraints:

1. **No network**: the manifest has no `INTERNET`. Network probes run on the shell side; the app only receives the result.
2. **Never launch the target**: no `am start` / monkey / attach. Vector loads the module when the target process starts.
3. **Reversible**: capture a baseline before writing; apply and revert both read back, and a command's exit code is not acceptance.
4. **Model separate from Android**: `model/` does not import `android.*` and contains no UI strings. Check items, constraints and verdicts are pure Java.

Target package ids, market URIs and domain rules live only in `model/TargetRegistry`; UI, shell and probes never compare against a package literal.

## Code map

```
app/src/com/walter/claudewilson/
├── MainActivity.java            lifecycle, permissions, network callbacks & receivers
├── Dashboard.java               page composition, apply/revert, scan scheduling
├── PreflightBar.java            preflight gate bar (ready / running / blocked)
├── PersonaPanel.java            6-tile persona workbench, region writes, IPv6 policy sync
├── PersonaEditSheets.java       device / SIM / GPS map / IPv6 bottom sheets
├── NetworkPanel.java            network card and one-tap probe/fix
├── DataCleanPanel.java          staged data clean UI (paired with DataClean.java)
├── AppVisibilitySheet.java      HMA-preset app visibility groups
├── TargetViewPanel.java         target view, HTTP ledger & 5-dim staging diagnostics
├── LedgerDb.java / LedgerIngestor.java  SQLite v2 diagnostic & upload ledger
├── RegionActions.java           baseline snapshot, subscription, restore
├── EnvSession.java              region transaction state (phase/token/baseline)
├── RootShell.java / ShizukuShell.java   unified root / Shizuku command channel
├── SystemBuild.java             build and operator property scripts
├── model/                       pure data and rules (62 files, zero android.*)
├── rule/                        pure probe rules (36 files)
├── platform/                    the only device collection layer (5 files)
└── hook/                        Vector module & native cloak bridge (21 files)
app/jni/
└── cwpersona.c                  ARM64 16KB BTI/PAC native cloak (libcwpersona.so)
tools/target_watch/              build & selftest baselines + hook coverage registry (3 JSON)
docs/index.html                  GitHub Pages interactive UX preview website
```

The important `model/` types:

- `TargetRegistry` / `TargetSpec`: target description;
- `ChatGptChecklist` / `ClaudeChecklist`: check items and cross-item constraints;
- `RiskModel`: constraint evaluation;
- `Snapshot` / `PlatformFacts` / `TargetEvidence`: immutable input for one scan;
- `CheckItem`: value, source, writability, coverage reason;
- `GeoTable` / `LocationPlan`: region coordinate table and deterministic location (jitter, coarse grid).

## One scan

```
Dashboard.startScan()
  ├─ Targets.refresh()                 package state, version, payload presence
  ├─ TargetEvidenceCollector           pm/dumpsys + name-level store inventory + self-check
  ├─ AndroidSnapshotCollector          one getprop, mounts, packages, attestation, TLS, network
  ├─ ChatGptRiskCollector / ClaudeRiskCollector
  │     ├─ fixed paths/keys read locally
  │     ├─ target hookcheck (only after the target has run)
  │     └─ CheckItem + CheckConstraint → RiskModel
  └─ ScreenUpdates.post → Dashboard.render()
```

A scan produces one immutable `Snapshot`. A target collector reads only fixed fields; the control app's root/mount view is never treated as a target fact.

## Target model

Both checklists are 1:1 data definitions:

| Target | Items | Cross-item constraints |
|---|---:|---:|
| Claude | 84 | 17 |
| ChatGPT | 82 | 22 |

The numbers move with releases. Tests assert breadth and key relations, not the exact count.

Every `CheckItem` value carries:

- `Verdict`: `CONSISTENT` / `CONFLICT` / `BOUNDARY` / `UNKNOWN`;
- `Coverage`: `OBSERVED` / `UNREADABLE` / `NO_RECORD` / `NOT_COVERED` / `SERVER_ONLY` / `STALE`.

The UI shows observed values and sources, not `A ≠ B` comparisons or verdict counts. A missing value must name its reason; it must not be painted as passing.

## Privileged channels

`RootShell` chooses at probe time:

```
su -c id -u  → 0        → root
else Shizuku ready      → shell (uid 2000)
else                     → read-only
```

Capability boundary:

| Operation | root | Shizuku |
|---|---|---|
| `cmd alarm set-timezone` | ✓ | ✓ |
| `cmd locale set-app-locales` | not needed (hook) | ✓ |
| `setprop gsm.sim.operator.*` | ✓ | ✗ |
| carrier-config override | ✓ | usually denied |
| `resetprop ro.*` / build properties | ✓ | ✗ |
| `pm clear` / multi-user actions | ✓ | partial |
| Vector hooks | ✓ | ✗ |

`RootShell.applyRegion` order: disable auto timezone → write timezone → (non-root) target/browser locale → (root) build or operator properties → carrier override → (root) SIM properties / simop. Any failed step becomes part of the `Outcome`; the caller decides whether to roll back.

## Region transaction

`EnvSession` is the only source of truth, stored in the `apply` SharedPreferences:

```
phase: OFF | APPLYING | ACTIVE | REVERTING | PARTIAL
token: monotonic; an older apply cannot publish after a newer action
baseline: captured on first apply; only the target for OFF
active: current iso / zone / locale / applied
```

Flow:

```
apply:
  startApply()  → token++, phase=APPLYING
  saveOriginal() → capture baseline on first apply
  RootShell.applyRegion()  [serialized by txLock]
  token still current? → finishApply(ok) → ACTIVE / PARTIAL

revert:
  startRevert() → token++, phase=REVERTING
  prepareRestore() → baseline / subscription / target
  RootShell.revert() [serialized by txLock]
  read back tz / SIM → finishRevert(ok) → OFF (clear baseline) or PARTIAL (keep)
```

Key properties:

- `Dashboard.txLock` prevents apply and revert from interleaving shell writes.
- The token discards the result of an apply that finished after the user tapped close.
- The baseline is updated only on the first apply or a changed active subscription; a repeat apply does not turn the simulated values into a new baseline.
- A failed read-back is not success: revert keeps the baseline and reports `PARTIAL` instead of deleting the snapshot.
- A real region change calls `clearSimOverrides()`, removing `root_op.<user>` / `root_carrier.<user>` for the current Android user. Re-tapping the same region keeps them.

## Data boundaries

What the app reads/writes:

| Path | Purpose |
|---|---|
| `SharedPreferences("apply")` | EnvSession, PersonaState, audit/backup pointers |
| `SharedPreferences("targets")` | selected target |
| `SharedPreferences("privacy")` | mask toggle |
| `files/` | audit log, crash log |
| `/data/local/tmp/claudewilson/<target>.json` | payload for Vector |
| `/data/local/tmp/claudewilson/backup/` | single-field edit backups |
| `/data/local/tmp/ssaid_orig_<user>` | AID restore snapshot |

It does not write system partitions, target private data (except explicit cleanup/single-field edits), accounts, tokens or cookie values.

Target collectors read fixed names and fixed keys; `TargetEvidence` carries no file contents. `Privacy` masking is a UI layer; it does not change the model or writes.

## Build and test

There is no Gradle. `app/build.py` drives `javac + d8 + aapt2 + apksigner`.

```bash
cd app
export CW_WORKSPACE=/path/to/android/toolchain   # aapt2 / d8 / apksigner
export CW_JBR=/path/to/jdk-21
export CW_OUT_DIR=/path/to/out                   # optional, defaults to app/out
python build.py
```

Output: `${CW_OUT_DIR:-app/out}/build-<timestamp>-<hash>/ClaudeWilson.apk`.

Tests:

```bash
cd app
python test.py
```

They cover model / rule / state machine / modern proxy rules / diagnostic parsers / shell-command construction and need no device. Current count: 837 assertions (moves with releases).

Install:

```bash
adb install -r app/out/build-*/ClaudeWilson.apk
```

The build also asserts that the manifest permission set stays fixed and that the DEX contains no out-of-scope network/location API.

## Adding a target

1. Add a `TargetSpec` to `model/TargetRegistry` (id, package, market URI, domain rule, support level).
2. For target-specific checks, add an `XxxChecklist` and `XxxRiskCollector`; do not add a target branch to `Dashboard`.
3. For in-process hooks, route through `hook/HookEntry` by `TargetSpec`; do not scatter package-literal checks.
4. Add fixtures covering at least "not installed", "not running" and "field unreadable".

Support levels:

| Level | Capability |
|---|---|
| `diagnostic` | read-only, no payload |
| `environment` | hooks + region/persona writes, no local identity operations |
| `full` | environment + data cleanup / local identity operations |

## Known limits

- Play Integrity verdict, hCaptcha, Codex device keys, account graph and server-side risk control are **server-side values**; local hooks cannot change them.
- TEE / StrongBox / hardware attestation can be observed, not forged.
- Direct inline `svc #0` raw syscalls and native `posix_spawn` are outside user-mode PLT/GOT hooks (standard libc `open`/`openat`/`fopen`/`getifaddrs`/`dl_iterate_phdr`/`__system_property_*` are covered by `libcwpersona.so`).
- `/system/bin/su` remains on disk: KernelSU's direct-su architecture. Hiding it inside the target is not the same as removing the file.
- Closing the region restores the **baseline of the first apply**, not "the previous region" and not factory settings.
- A region change discards the current space's manual SIM overrides; they are not restored if the apply fails.

## Community

- [LINUX DO](https://linux.do/)

## License

This project is licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)**. Noncommercial use only.

```text
Required Notice: Copyright (c) 2026 ClaudeWilson contributors
```

Commercial use, commercial distribution, or commercial integration requires a separate license; no commercial license is granted by default.

This is not an OSI-approved open-source license; it is source-available / noncommercial.

---

<p align="center"><sub>ClaudeWilson · environment observation and reversible alignment · Android 13–17</sub></p>
