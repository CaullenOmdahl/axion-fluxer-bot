# Axion Fluxer Bot & Validator

Open-source moderation, help-desk, public repository validation bot, and live ecosystem ledger ([builds.dumawtf.com](https://builds.dumawtf.com)) for Fluxer communities.

Published publicly for full transparency into how **`Axion Validator` (`!validate`)** scores launch fidelity, audits DMCA/license/security hygiene, checks platform compatibility, and computes engine-only codebase lineage.

## Public Web Dashboard ([builds.dumawtf.com](https://builds.dumawtf.com))

Served directly by `bot/web_dashboard.py`:

- **`/`** — Searchable, multi-column sortable build ledger with OS, GPU vendor, graphics API, and verdict filters, automatic cross-host same-slug mirror collapsing, **AI-approved duplicate/relocation merging** (`bot/repo_merger.py`) for repositories sharing an exact name or developer, **nonexistent-repo rejection** (accepting unavailable repositories only when confirmed `dmca_removed` / HTTP 451), preserved snapshot reports for archived or `dmca_removed` repositories, and a public submission box with live FIFO queue-position tracking (`/api/submit/status`).
- **`/report/<repo>`** — Canonical per-build audit report showing line-quoted launch settings, DMCA/license/trust findings, release provenance, `v6` OS/GPU compatibility matrix, an interactive `v3` codebase composition donut, and a structured **Dispute** drawer (`POST /api/dispute`, zero prompt injection — comments are persisted in SQLite and forwarded to maintainer mod-log only, while eligible categories trigger a blind code-only re-check).
- **`/lineage`** — Interactive ecosystem genealogy tree spanning Core Families, Partial overlap builds, and Independent / Clean-Room repositories.
- **`/compare`** — Side-by-side Project A vs Project B diff view comparing scores, OS/GPU compatibility, all 18 canonical launch settings (with a diff-only toggle), and lineage composition.
- **Public JSON endpoints:** `/api/builds`, `/api/builds/detail?repo=<key>`, `/api/lineage`, `/api/submit/status`, `/healthz`.

## Axion Validator (`@Axion !validate [--dev] [--mod|--runner] <repo>`)

Supports **GitHub** (`owner/repo`, `owner/repo@branch`, `https://github.com/owner/repo[/tree/branch]`, with automatic rename/relocation tracking), **GitLab** (`https://gitlab.com/group/[subgroup/]repo[/-/tree/branch]`, plus self-hosted `gitlab.*` instances), **Forgejo / Gitea** hosts (**Codeberg** `codeberg.org`, **Codefloe** `codefloe.com`, `git.gtahub.st`, and self-hosted instances), and **Radicle** (`https://radicle.network/nodes/<seed>/rad:<rid>` including URL-encoded `rad%3A...` links, `https://app.radicle.xyz/nodes/<seed>/rad:<rid>`, `https://<seed>/rad:<rid>`, or bare `rad:<rid>` with automatic multi-seed discovery).

- **Source resolution (`bot/source_resolver.py`):** If the default branch is a landing page with `0` source files, the validator automatically inspects other branches, public Release source archives, and linked mirror/upstream repositories (1 hop max). Repositories that still contain `0` source files report **`N/A (No source code)`** and **`WARN`** (never a false `100/100 PASS`).
- **Queue feedback:** Concurrent submissions enter a FIFO queue and report an explicit **Queued** status with live queue position rather than dropping requests or prompting users to resubmit.
- **Result caching:** A commit never changes, so finished results do not expire with time. Cached results are refreshed only when a repository gets a new commit, its metadata or comparison anchor changes, or the scoring rules/prompts change. Unfinished parts are retried on the next request while completed parts are kept.

### Deterministic Scoring Rubric (`bot/repo_validator.py`)

#### 1. Hardware Fidelity (`100/100` → `0/100`, 16 GB card baseline, `bot/default_settings.py`)

- Scores the picture quality a **new user gets on a fresh launch**, before changing any setting. Where a first-run preset chooses a profile from GPU memory, a **16 GB card** is assumed and cited.
- A read-only AI investigator (`list_files`, `search_many`, `read_many`) inspects the whole repository and extracts raw values across **18 canonical launch-setting kinds**. Every reported value must quote exact lines from the repository, and every penalty requires a second, separate verification pass. Unconfirmed reductions are marked unsettled (`N/A`) rather than scored.
- Pure-Python pricing (`default_settings.price()`) is decoupled from raw `DefaultSetting.value` extractions via separate `_SETTINGS_RULES` and `_PRICE_RULES` digests, so changing weights re-prices all cached builds offline with **zero LLM calls**:
  - `render_scale`: `< 0.66` **`-10`**, `<= 0.505` **`-20`**, `<= 0.34` **`-30`** (`0.67` / 1440p→4K is console level `0`).
  - `mip_skip`: **`-20` per dropped top texture level** (cap **`-40`**).
  - `mip_bias`: **`-20` per unit of positive bias** (cap **`-40`**; `<= 0.1` ignored as imperceptible).
  - `dynamic_mip_thinning` (automatic runtime VRAM-pressure mip drops such as `band_drop` / `adaptive_drop`): **`-10` per level** (`-5` minimum, cap **`-25`**).
  - `secondary_mip_bias` (console upscaler word-12 LOD bias): softened **`-5`**, ignored/dropped **`-15`**.
  - `texture_scale`: `< 0.99` **`-10`**, `<= 0.50` **`-20`**, `<= 0.25` **`-30`**.
  - `texture_max_size`: `< 4096 px` **`-15`**, `<= 1024 px` **`-30`**.
  - `texture_budget_mb`: `< 2048 MB` **`-10`**, `< 1024 MB` **`-20`**.
  - `detail_distance`: `< 0.99` **`-10`**, `<= 0.50` **`-20`**.
  - `effect_scale` (shadows/reflections/effects lowered below game requests): `< 0.99` **`-5`**, `<= 0.50` **`-10`**, `<= 0.25` **`-15`**.
  - `ui_scale` (`< 0.99`): **`-10`**; `console_profile` (defaults to Series S tier): **`-10`**; `anisotropy_override` (`< 0` lowered/disabled): **`-10`** (forced positive override such as `16x` = `0`).
  - `ray_tracing` off at launch: **`-15`**; `rt_completeness` (runtime drops/masks BVH/BLAS geometries): **`-10`**.
  - `frame_generation` on at launch: **`-25`**; `mip_streaming_throttle` active by default: **`-5`**; `shader_replacements` active by default: **`-5`**.
- **Deterministic tree & code deductions:**
  - Tracked replacement-shader or replacement-asset bundles (`shaders/replace/`, `shader-replace/`, `asset-replace/`, `texture-replace/`, etc., excluding test/fixture/doc paths): **`-5`** (`1–10` files), **`-15`** (`11–50`), **`-20`** (`51–150`), **`-25`** (`>150`), without double-charging the LLM `shader_replacements` setting.
  - Hardcoded downscale/FPS cheats (`skip_draw = true`, `force_low_res = true`, `fps_multiplier >= 2`, hardcoded scale `< 0.66`): **`-20` each** (cap **`-60`**).
  - Hardcoded frame-gen/upscaling defaults in sampled code: **`-25` each** (cap **`-50`**); warning-level knobs: **`-5` each** (cap **`-15`**); warning-level parity clamps: **`-10` each** (cap **`-40`**).
- **Mods & unverified builds:** Repositories whose launch settings cannot be read or verified report **`N/A`** fidelity (never a false `100/100`). Auto-detected (or `--mod`) mods/plugins also report **`N/A`** fidelity and instead receive a dedicated **Security / Malware Risk (`0/100` → `100/100`)** score (`+45` per malware/obfuscation/credential-stealer `FAIL`; `+20` per capability/prebuilt-binary/hook `WARN`, capped at `40`).

#### 2. DMCA Risk & License Hygiene (`0/100` → `100/100`)

Calibrated to public Nov–Dec 2026 `github/dmca` notices. Starts at `0/100` (clean-room baseline):

- **`100/100` (`FAIL`, proven takedown triggers):**
  - The commercial game named anywhere across the entire unpacked repository (`bot/name_scan.py`, noting when any files could not be read).
  - Crediting or linking previously DMCA-removed upstream repositories in `README` / `CREDITS` / `NOTICE` / `THIRD-PARTY` docs.
  - Citing a leaked commercial build version explicitly named in DMCA filings.
  - Repositories confirmed removed by DMCA takedown (e.g. HTTP 451 / `dmca_removed` ledger state, always floored at `FAIL`).
- **Tiered risk points (capped at `95`):**
  - Tracked proprietary game/console assets, dumps, bootroms, or keys (`.xvd`, `.xex`, `.rpf`, `.dds`, `.bik`/`.bk2`, `.wem`/`.bnk`, `prod.keys`, `title.keys`, `bootrom`, `game_dumps`, etc.): **`+60` each (`FAIL`)**.
  - Committed screenshot/capture media (`captures/`, `screenshots/`, `ingame*`, etc.): **`+35` (`WARN`, grouped)**.
  - "Bring your own files" / single-build setup wording in docs: **`+25` (`WARN`)**.
  - Copyleft license conflict (non-copyleft repo referencing `GPL`/`LGPL`/`AGPL` in manifests): **`+25` (`FAIL`)**. Repositories are validated against their own declared license; custom/source-available root `LICENSE` / `LICENCE` / `COPYING` files (including GitHub `NOASSERTION`) do not trigger false missing-license warnings.
  - Tracked Microsoft `BCPack` decode tables: **`+20` (`WARN`-only)**.
  - SDK/codename/header path fingerprints (`d3d12_xs.h`, `xg_xs.h`, `dstorage_xs.h`, `gdkx`, `scarlett`, etc., skipping clean-room `.rs`, `.py`, `.ts`, `.js`, `.go`, `.zig`, `.md` sources): **`+15` (`WARN`-only)**.
  - Grouped prebuilt host binaries, compiled shaders, or archives (`.dll`, `.exe`, `.dxil`, `.spv`, `.zip`, etc. — exempting synthetic test/benchmark shaders and compiled shaders paired with matching source in-tree) or opaque `.bin` data tables (exempting benign UI font/glyph/icon/palette `.bin` files): **`+10` (`WARN`-only)**.

#### 3. Runnable-Engine Codebase Overlap, Genealogy (`v3` Composition) & `RepoFacts` v4 (`bot/lineage.py`, `bot/repo_facts.py`)

- Compares **strictly runnable production engine source lines** (`8 MiB` per-file ceiling, meaningful-LOC weighted, intra-repo duplicate SHAs collapsed) against the **Core Family & Branch Backbone**:
  - **VIctory** (`Marvisak/VIctory`) → **hyphenn** (`fxceless/victory-fork`) → **ReVIctory** (`ReTerryDavis/ReVIctory`)
  - **VIctory** → **PengVIn** (`rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b`)
  - **VIctory** → **Larp** (`larpcity/larp`) → **Larp-More-Better** (`larp-more-better/larp-more-better`), **Darner** (`TrustNo1/Darner`), **Vodka** (`skuza-oss/vodka` → **Vodka Continued** & **Hustler (CoinTosser)** → **LarpSandwich Native**), & **Kelvaroq** (`fablinoo/kelvaroq`)
  - **Leonida** (`ItsNotRexed/Leonida`)
  - **xcl** (`ivall/xcl` / `xcl-dev/xcl`)
  - **Xbox2Windows** (`R0Y00/Xbox2Windows`)
  - **TuxBox** (`brcly/TuxBox`)
  - **Kelvaroq (Archive Rust)** (`stellarr-studio/kelvaroq`)
  - Plus any **advertised upstream fork parent** and persistent custom `!anchor` repositories.
- **Runnable-code-only exclusions:** Excludes non-code/docs (`README.md`, manifests, assets), all line and multiline `/* ... */` comments, shader files (`.hlsl`, `.glsl`, `.wgsl`, `.metal`, `.comp`, `.vert`, `.frag`, `.slang`), vendored third-party directories (`third_party/`, `vendor/`, `external/`, `deps/`, `node_modules/`), replacement-asset directories, test/benchmark/example suites (`tests/`, `benches/`, `*_tests.rs`, `*.test.ts`, plus brace-balanced inline Rust `#[cfg(test)] mod ... { ... }` blocks), and UI translation tables (`locales/`, `i18n/`).
- **Matching & `v3` 100% composition:**
  - Exact Git blob SHAs count as `100%` shared.
  - Modified files match by normalized path (**`>= 15%`** threshold), unique `src/<subdir>/...` or `<parent>/<file>` tail path (**`>= 20%`** threshold), upstream-containment rescue (**`>= 20` shared lines covering `>= 35%` of the upstream file**), unique non-generic basename fallback (**`>= 25%`** threshold), and anchor-wide distinctive-line corpus matching (**`df <= 3`**, **`>= 30%`** threshold) for split, merged, or completely renamed modules.
  - Produces an exclusive, non-double-counted **100% per-generation `v3` composition** where `Original code % == round(novel_pct, 1)`. Repositories with `5%–14.9%` overlap are classified as **Partial overlap** (never mislabeled **Independent / Clean-Room**).
- **Offline `AnchorSnapshot` & persistent `RepoFacts` v4 (`RF03` framing):**
  - Built-in anchors (including offline/archived upstreams) are compared through saved line hashes (`bot/anchor_snapshot.py`), which hold zero source code.
  - Audited commits persist compact binary **`RepoFacts` v4** files (`.rf3` delta-varint line-ID counts backed by a shared append-only 8-byte `blake2b` dictionary `line_dict.bin`, holding zero raw source text), allowing `recompute_all_from_facts_async()` to recompute the entire ledger in seconds after rule, weight, anchor, or lineage updates with **zero Git clones, zero forge API calls, and zero LLM calls**.

#### 4. Whole-Repo Trust Surface, Release Provenance & Platform Compatibility (`v6`, `bot/platform_compat.py`)

- **Whole-repo security & capability audit:** Scans every unpacked runtime file (not just an 8–20 file sample) for high-privilege capabilities — **Native DLL/ASI**, **Memory / Hooks**, **Detached Background Workers**, **Admin / Driver Mutation**, **Self-Updaters / Binary Fetchers**, **Outbound Network**, **Shell / Subprocess**, and **Prebuilt Binaries** — alongside **Release Provenance** (`CI-Automated Releases`, `Owner-Built Releases (Outside CI)`, or `Source / Local Build`).
- **Platform & Hardware Compatibility Matrix (`COMPAT_SCHEMA_VERSION = 6`):** Deterministically detects host OS (**Windows Native**, **Linux Native ELF** vs **Linux via Wine/Proton Wrapper**, **macOS Native Metal**), GPU vendors (**NVIDIA**, **AMD**, **Intel**, **Apple Silicon** — distinguishing host-enforced Wave64-only shader gates from guest RDNA2 `wave64` decoders, detecting `wave64: bool` / `lower/nvidia` Wave32 paths and Cargo vendor features, excluding guest `axion-d3d12` COM shims from host D3D12, and preventing bare guest `RDNA2`/`RDNA3`/`RDNA4` mentions from biasing AMD), graphics APIs (`D3D12`, `Vulkan`, `Metal`, `AMD Direct DRM`), upscalers (`DLSS`, `DLSS-FG`, `DLSS-RR`, `FSR`, `FSR-FG`, `XeSS`, `MetalFX`), and VRAM floor (`8 GB Series S` profile vs `12 GB+`).

## Fluxer Commands & Result Delivery

Prefix commands with `@Axion` in external servers:

- **`!validate [--dev] [--mod|--runner] <repo>`** — Audit a public repository (pass `--dev` for remediation notes, or override mod/runner auto-detection).
- **`!anchor <list|add|remove>`** — List built-in and custom overlap anchors, or manage custom anchors *(Moderator / Admin / Lead Dev)*.
- **`!ledger <list|show|status|link>`** — Inspect tracked repositories, update lifecycle states (`active`, `dmca`, `relocated`, `archived`, `private`, `unreachable`), or link relocated/moved repos.
- **`!help`** — Display command help.

**Where results appear:**
- In a channel, a compact summary card shows scores, verdict, and key points, with a thread holding the full report (up to 150 findings, noting any omitted count).
- Where threads are unavailable (DMs, nested threads, or missing permissions), the full report is sent inline across one or more cards.

## Security & External-Guild Isolation

- **Public-only:** Repositories are fetched without credentials and private repositories are rejected. One exception: repositories listed in `VALIDATE_OWN_REPOS` can be checked by authorized `!validate` users even while private so reviewers can vet code they cannot read; results are published unedited and the GitHub token is never sent to any other host or repository.
- **External Fluxer servers:** Only the validation suite (`!validate`, `!anchor`, `!ledger`, `!help`) is active (gated to `Helper`, `Moderator`, `Admin`, `Lead Dev`, `Veteran Tester`, or the bot owner). Zero auto-moderation, strikes, or admin tools run in external servers.

## Running Tests

```bash
PYTHONPATH=. pytest -q
```

Or with the standard library runner:

```bash
python3 -m unittest discover -s tests -v
```
