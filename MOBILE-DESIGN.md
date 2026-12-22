# SentinelDroid — MOBILE-DESIGN.md (Schema 2)

## 1. App Read
- **Kind**: Android 10+ local security infrastructure & DNS firewall console (`com.sentineldroid.security`)
- **Audience & context**: Technical Android users inspecting live DNS traffic, sideloaded apps, APKs before install, and device security posture (often one-handed in dark environments)
- **Platforms**: Android 10+ (API 29–34), Kotlin + Jetpack Compose (Material 3)
- **Posture**: Android-first instrument (technical dark console, zero generic SaaS cards)

## 2. Visual Territory & Dials
- **Territory**: *Aircraft Cockpit Diagnostic Panel × Unix `dmesg` / Packet Monitor*
- **Not**: Generic AI dark navy + purple gradient + neon glow + card-stack dashboard
- **Dials**: `DESIGN_EXPRESSION = 5` | `MOTION_INTENSITY = 4` | `VISUAL_DENSITY = 8` (high-density diagnostic console)

## 3. Reference Principles
- **Unix `dmesg` / Wireshark packet stream**: Tabular timestamps + monospace domains + inline severity codes with hairline rules instead of rounded card wrappers.
- **Flight instrument panel**: One dominant operational readout per viewport, restrained semantic signal colors (emerald = armed/safe, amber = advisory, red = blocked/critical), zero decorative glow.

## 4. Visual DNA & Design Tokens
- **Palette (Matte Carbon Slate — WCAG AA >= 4.5:1)**:
  - `BgCanvas` `#0B0E11` (matte carbon base)
  - `SurfaceBar` `#13181F` (bottom nav, top headers, focused input bars only)
  - `SurfaceElevated` `#1B222C` (pressed states, active chips)
  - `DividerHairline` `#232C38` (1dp structural separators — replaces nested card borders)
  - `TextPrimary` `#E6ECF2` (> 14:1 contrast)
  - `TextSecondary` `#8B98A8` (> 6:1 contrast)
  - `SignalEmerald` `#22C58B` (primary accent: armed VPN, verified safe)
  - `SignalAmber` `#E5A93B` (advisory / sideload / medium-high risk)
  - `SignalRed` `#E05252` (blocked DNS / critical risk / disarm action)
  - `SignalBlue` `#4DA6E8` (informational telemetry)
- **Typography (5-step Material 3 scale + `tnum` tabular numerals)**:
  - `displayLarge` 40sp Bold (`tnum`) — Hero posture readout only
  - `titleLarge` 20sp SemiBold — Screen titles
  - `titleMedium` 16sp SemiBold — Section headings & primary row titles
  - `bodyMedium` 14sp Regular — Standard readable copy
  - `labelMedium` 12sp Medium — Metadata, timestamps, hash strings (never below 12sp)
- **Shape**:
  - `4.dp` status tags & risk meter bars
  - `10.dp` controls, inputs, primary action buttons
  - `16.dp` modal / hero container only

## 5. Screen Archetypes (Sameness Check: 4 distinct archetypes across 5 tabs)
| Tab | Intent | Archetype | Focal Point | Surface Strategy |
|---|---|---|---|---|
| Tổng quan | Live security status | **Hero** | Leading posture score + armed state + 24-bar DNS activity strip | Open canvas + hairline list |
| Tường lửa | Monitor & filter DNS | **Dashboard** | Live monospace DNS query stream | Dense terminal ledger + inline filter |
| Ứng dụng | Audit installed apps | **List** | Risk-sorted ledger with thin vertical risk bar | Flat hairline rows + `AnimatedVisibility` detail |
| Quét File | Inspect APK before install | **Focused Task** | Dropzone picker → Shannon Entropy Canvas gauge + SHA-256 copy | Task workbench |
| Hệ thống | Device posture & VT key | **List** | Grouped security checklist + masked VT API key input | Grouped hairline checklist |

## 6. Mechanical & Visual QA Checklist
- Zero inline hex colors in `MainScreen.kt` (100% `SentinelColors` / `MaterialTheme.colorScheme`)
- Zero em dashes (`—`) or en dashes (`–`) in UI strings
- Zero emoji used as icons (Material Rounded vector icons only)
- Minimum 48dp touch targets on interactive rows/buttons
- `key=` on every `LazyColumn` item + `rememberSaveable` on tab/filter state
- `collectAsStateWithLifecycle()` in `MainActivity.kt`
