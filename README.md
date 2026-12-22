# Axion Fluxer Bot & Validator

Open-source moderation, help-desk, and public repository validation bot for Fluxer communities.

Published publicly for full transparency into how **`Axion Validator` (`!validate`)** scores repositories, checks DMCA/license hygiene, and measures shared source LOC.

## Axion Validator (`@Axion !validate <repo>`)

Supports **GitHub** (`owner/repo`, `owner/repo@branch`, `https://github.com/owner/repo[/tree/branch]`), **GitLab** (`https://gitlab.com/group/[subgroup/]repo[/-/tree/branch]`, plus self-hosted `gitlab.*` instances), **Forgejo/Gitea** hosts (**Codeberg** `codeberg.org`, **Codefloe** `codefloe.com`, etc.), and **Radicle** (`https://app.radicle.xyz/nodes/<seed>/rad:<rid>`, `https://<seed>/rad:<rid>`, or bare `rad:<rid>`).

### Deterministic Scoring Rubric (`bot/repo_validator.py`)

1. **Hardware Fidelity (`100/100` → `0/100`):**
   - Starts at `100/100` and deducts points only for negative deviations from console hardware defaults:
     - Hardcoded downscaling below console-native (`< 0.66`, e.g., `0.50`, `force_low_res = true`, `skip_draw = true`, `fps_multiplier >= 2`): **`-20` each** (cap `-60`).
     - Frame generation or aggressive upscaling **enabled by default**: **`-25` each** (cap `-50`).
   - Safe native/console defaults (`1.0`, `0.67` FSR Quality `1440p → 4K`, `false`, `Off`, `Disabled`) and opt-in toggles/struct fields are **never penalized**.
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

4. **Security & External-Guild Isolation:**
   - **Public-only:** never sends `GITHUB_TOKEN` or any private credential when validating repositories; private repos are rejected.
   - **External Fluxer servers:** only `@Axion !validate <repo>` is enabled (restricted to `Helper`, `Moderator`, `Admin`, `Lead Dev`, `Veteran Tester`, or the bot owner). Zero auto-moderation, strikes, or admin tools run in external servers.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
