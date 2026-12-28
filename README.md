# Axion Fluxer Bot & Validator

Open-source moderation, help-desk, and public repository validation bot for Fluxer communities.

Published publicly for full transparency into how **`Axion Validator` (`!validate`)** scores repositories, checks DMCA/license hygiene, and measures shared source LOC.

## Axion Validator (`@Axion !validate <repo>`)

Supports **GitHub** (`owner/repo`, `owner/repo@branch`, `https://github.com/owner/repo[/tree/branch]`), **GitLab** (`https://gitlab.com/group/[subgroup/]repo[/-/tree/branch]`, plus self-hosted `gitlab.*` instances), **Forgejo/Gitea** hosts (**Codeberg** `codeberg.org`, **Codefloe** `codefloe.com`, etc.), and **Radicle** (`https://radicle.network/nodes/<seed>/rad:<rid>` including URL-encoded `rad%3A...` links, `https://app.radicle.xyz/nodes/<seed>/rad:<rid>`, `https://<seed>/rad:<rid>`, or bare `rad:<rid>` with automatic multi-seed discovery across `seed.radicle.xyz`, `oak.radicle.garden`, `iris.radicle.xyz`, etc.).

### Deterministic Scoring Rubric (`bot/repo_validator.py`)

1. **Hardware Fidelity (`100/100` → `0/100`):**
   - Scores the picture quality a **new user gets on first launch**, not every option in the code. Where a preset depends on the card, a 12 GB card is assumed, and the result card says so.
   - An AI investigates the whole repository with read-only tools (list, search, read) and reports the settings in force (`bot/default_settings.py`). It follows launchers, scripts, first-run presets and the project's own meaning of names such as "performance".
   - Every value must quote real lines of the repository, and every penalty needs a second, separate check. A value whose size the code never states is listed but not scored.
   - Fixed prices, so equal builds get equal scores:
     - Render scale: below `0.66` **`-10`**, `0.50` or less **`-20`**, `0.34` or less **`-30`**. `0.67` (1440p to 4K) is console level.
     - Dropped texture levels or blurrier texture bias: **`-20` per level** (cap `-40`). Half-size textures `-20`, quarter-size `-30`.
     - Texture size limit `-15`/`-30`, small texture memory budget `-10`/`-20`, shorter detail distance `-10`/`-20`, lower effect quality `-5` to `-15`, half-size interface `-10`.
     - Ray tracing off **`-15`**, frame generation on **`-25`**.
   - Hardcoded cheats in sampled files (`skip_draw = true`, `force_low_res = true`, `fps_multiplier >= 2`): **`-20` each** (cap `-60`).
   - When the settings cannot be read or none are found, the score is **`N/A`**, never a false `100/100`. A possible reduction that the second check cannot confirm is also shown as **`N/A`** rather than scored.
   - Results never expire with time, because a commit never changes. A stored result is used until the repository gets a new commit, its details change, a comparison repository changes, or the scoring rules or prompts change. Parts that failed or could not be settled are tried again on the next request; finished parts are kept.
   - Repositories with `0` source code files report **`N/A (No source code)`** and **`WARN`** (never a false `100/100 PASS`).
   - If the default branch is a landing page with `0` source files, the validator automatically inspects other branches to find and audit the real source branch.

2. **DMCA Risk (`0/100` → `100/100`):**
   - Starts at `0/100` (100% clean-room zero risk) and scales up to `100/100` (clear violation):
     - The commercial game named anywhere (file names, code, comments, docs, repository name or description): **automatic `100` (`FAIL`)**. This reads the whole repository, not the sample, and says so when some files could not be read.
     - Tracked proprietary binaries, game archives, captures, keys, or SDK files (`.dll`, `.exe`, `.xvd`, `.xex`, `.rpf`, `.pak`, `.dds`, `.bik`/`.bk2`, `prod.keys`, etc.): **`+35` each (`FAIL`)**.
     - Tracked `bcpack` decode tables alone: **`+15` (`WARN`-only)** — attributed to **Microsoft**.
     - License conflicts (non-copyleft repo referencing `GPL`/`LGPL`/`AGPL` in manifests): **`+25` (`FAIL`)**. Repos are validated against their **own** declared SPDX license.
   - Clean-room HLE/loader source files (`.rs`, `.py`, `.ts`, `.js`, `.go`, `.zig`, `.md`) are not falsely flagged as proprietary binary dumps.
   - Attributes DMCA risk to **Microsoft** (platform/SDK/tables) or **Publisher** (game assets).

3. **Line-Verified Shared LOC (`Codebase Overlap`):**
   - Compares actual source code files only (excluding `LICENSE`, `README.md`, images, `.txt`) against **Vodka** (`skuza-oss/vodka`), **Larp** (`larp-more-better/larp-more-better`), and any **advertised upstream fork parent**.
   - A built-in anchor that is no longer online is compared through saved line hashes (`bot/anchor_snapshot.py`), which hold no source code.
   - Exact Git blob-SHA matches count as `100%` shared; modified files matching normalized paths (handling nested directories and renamed crate prefixes) have their top 12 largest files fetched and **line-diffed** (ignoring blank lines, comments, and bare `{}` syntax).

4. **Whole-Repo Trust Surface, Release Provenance & Platform Compatibility (`bot/platform_compat.py`):**
   - **Whole-repo security & capability audit:** Scans every unpacked text file in the repository (not just the 8–20 file sample) for high-privilege capabilities — including **Detached Background Workers** (`CREATE_NO_WINDOW` / post-exit helpers), **Admin / Driver Mutation** (UAC elevation, `NvAPI_DRS_SetSetting`, `HKLM` writes), **Self-Updaters / Binary Fetchers**, **Native DLL/ASI**, **Memory / Hooks**, and **Release Provenance** (`CI-Automated Releases` vs `Owner-Built Releases (Outside CI)` vs `Source / Local Build`).
   - **Platform & Hardware Compatibility Matrix:** Deterministically detects host OS support (**Windows Native**, **Linux Native ELF** vs **Linux via Wine/Proton Wrapper**, **macOS Native Metal**), GPU vendor support (**NVIDIA**, **AMD**, **Intel**, **Apple Silicon** — including single-vendor lock-in vs multi-engine support), graphics APIs (`D3D12`, `Vulkan`, `Metal`, `AMD Direct DRM`), SDK upscalers (`DLSS`, `FSR`, `XeSS`, `MetalFX`), and VRAM floor (`8 GB Series S` profile vs `12 GB+`), with dashboard filters (`#osFilter`, `#gpuFilter`).

5. **Where results appear:**
   - In a channel, a short card shows the scores, verdict and main points. A thread on it holds the full report: every topic at full length and up to 150 findings, with the number left out stated.
   - Where threads are not possible (direct messages, inside a thread, missing permission), one card shows the complete text instead, or the report follows in the messages below it when it is too long for one card.

5. **Security & External-Guild Isolation:**
   - **Public-only:** repositories are read without credentials and private repos are rejected. One exception: the project's own repositories, listed in `VALIDATE_OWN_REPOS`, can be checked by anyone who may use `!validate` even while they are private, so that people can vet code they cannot read. Results are shown unedited. The bot's token is sent only to GitHub and is never used for another repository.
   - **External Fluxer servers:** only `@Axion !validate <repo>` is enabled (restricted to `Helper`, `Moderator`, `Admin`, `Lead Dev`, `Veteran Tester`, or the bot owner). Zero auto-moderation, strikes, or admin tools run in external servers.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
