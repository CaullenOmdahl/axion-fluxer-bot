# Axion Validator Bot — v6 Concrete Implementation Specification (`bot/provenance/SPEC.md`)

Target repository: `/home/caullen/Documents/Dev/Workspaces/axion-fluxer-bot`
Status: **Milestone 0 Consensus Contract Spec (v6)** — reconciled with unanimous 3/3 consensus across Claude Opus 5.5, Gemini Carbon, and DeepSeek V4.1 Flash. Locks SQLite DDL, backfill, `fp_version = 1` constants/lexer rules, Snapshot v2 + 19-snapshot Tier 0 seed table (including the `73afd1de...` synthetic-commit guard), and UI/Embed DTO contracts.

---

## 1. Contract 1 — Exact SQLite DDL, `/data` Paths, Threading & First-Boot Backfill

### 1.1 Volume Paths & Fail-Closed Startup Guard (`bot/config.py`)

| Setting | Env Var | Production Default (`/data` present) | Local Dev / Pytest Fallback |
|---|---|---|---|
| Authoritative DB | `MEMORY_DB_PATH` | `/data/axion-memory.db` | `<tmpdir>/axion-memory.db` (only when `RAILWAY_ENVIRONMENT` and `REQUIRE_PERSISTENT_DATA` are unset) |
| Moderation Strikes DB | `STRIKE_DB_PATH` | `/data/axion-strikes.db` *(kept separate; untouched)* | `<tmpdir>/axion-strikes.db` (only when unset) |
| Provenance DB | `PROVENANCE_DB_PATH` | `/data/axion-provenance.db` | `<tmpdir>/axion-provenance.db` (only when unset) |
| Snapshot v2 Store | `SNAPSHOT_V2_DIR` | `/data/anchor_snapshots_v2` | `bot/anchor_snapshots_v2` (read-fallback to `bot/anchor_snapshots`) |
| DB Backup Dir | `DB_BACKUP_DIR` | `/data/backups` | disabled unless set |

> [!CAUTION]
> **Fail-Closed `/tmp` Guard:** If `RAILWAY_ENVIRONMENT` or `REQUIRE_PERSISTENT_DATA=1` is set and ANY of `MEMORY_DB_PATH`, `STRIKE_DB_PATH`, `PROVENANCE_DB_PATH`, or `SNAPSHOT_V2_DIR` resolves under `/tmp/` or a non-writable parent directory, startup MUST raise `RuntimeError` immediately rather than silently writing durable or witness state to ephemeral container storage (fixing `config.py:67-68`).

### 1.2 Connection Pragmas, Writer Actor & Free-Space Guard

Every writer and pooled reader connection on `/data/axion-memory.db`, `/data/axion-strikes.db`, and `/data/axion-provenance.db` applies:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -32768; -- 32 MiB page cache per connection
```

- **Threading model:**
  - One dedicated single-thread writer queue (`SQLiteWriterActor`) per DB file; zero concurrent writers in-process.
  - Read-only pool (`N = 4` connections opened with `sqlite3.connect(f"file:{path}?mode=ro", uri=True)`) dispatched strictly via `asyncio.to_thread(...)`. **Zero `sqlite3` calls are permitted on the asyncio event loop thread.**
  - **Atomic transactional write ordering in `axion-provenance.db`:**
    `(1) blobs + blob_scan_findings + commit_tree_paths -> (2) commits + blob_occurrences -> (3) repo_commit_heads (completeness flags committed LAST) -> (4) kgram_index + idf_clusters/stoplist + provenance_edges + materialized_builds + materialized_lineage + provenance_meta`.
  - **Disk & WAL maintenance:** Before bulk ingestion or backup, verify `shutil.disk_usage("/data").free >= 64 * 1024 * 1024` (64 MiB). Run `PRAGMA wal_checkpoint(TRUNCATE)` every 50 write transactions or 15 minutes, and daily `VACUUM INTO '/data/backups/<db>.bak'` (requiring `free >= 2 * db_size_bytes + 64 MiB`).

### 1.3 `/data/axion-memory.db` DDL (Durable Authoritative Human, AI & Witness State)

All existing tables in `memory.py:50-212` (`memories`, `conversation_turns`, `contributor_links`, `validator_anchors`, `repo_relocations`, `pending_validations`, `repo_merge_decisions`, `repo_disputes`) remain intact. `/data/axion-strikes.db` stays in its own file. Legacy `validation_cache` and `repo_ledger` are retained read-only during migration and no longer queried by request paths after cutover.

**Canonical `repo_id` Rule (Fixes Radicle Base58 Case Corruption):**
- Host-based repos: `"{host.lower()}/{owner.lower()}/{repo.lower()}"` (e.g., `"github.com/marvisak/victory"`, `"git.gtahub.st/trustno1/darner"`).
- Radicle repos: `"rad:{exactCaseBase58Rid}"` (e.g., `"rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b"`). Seed hosts (`oak.radicle.garden`, `seed.radicle.xyz`) are stored in `repo_endpoints`, eliminating cross-seed duplicate rows while preserving case-sensitive Base58 RIDs. Legacy `/report/<old_key>` aliases remain supported.

```sql
-- Canonical repository identity & discovery quarantine state (authoritative lifecycle root behind corpus_seq).
CREATE TABLE IF NOT EXISTS repo_registry (
    repo_id          TEXT PRIMARY KEY,
    display_repo     TEXT NOT NULL,
    primary_host     TEXT NOT NULL,
    primary_url      TEXT NOT NULL,
    discovered_via   TEXT NOT NULL DEFAULT 'submit'
                     CHECK (discovered_via IN ('submit', 'curated', 'quarantined_parent', 'quarantined_mirror')),
    quarantined      INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0, 1)),
    repo_created_at  INTEGER,          -- Host-reported repository creation unix ts (lower bound ONLY, never blob existence)
    first_seen_at    INTEGER NOT NULL, -- Earliest unix ts observed by bot or seed report
    notes            TEXT NOT NULL DEFAULT '',
    updated_at       INTEGER NOT NULL
);

-- Multi-seed / multi-URL endpoints for a canonical repo_id (especially Radicle seed hosts).
CREATE TABLE IF NOT EXISTS repo_endpoints (
    repo_id          TEXT NOT NULL REFERENCES repo_registry(repo_id) ON DELETE CASCADE,
    host             TEXT NOT NULL,
    url              TEXT NOT NULL,
    last_seen_at     INTEGER NOT NULL,
    PRIMARY KEY (repo_id, host)
);

-- Explicit lifecycle status & admin status locks (prevents automated probes from un-DMCAing locked rows).
CREATE TABLE IF NOT EXISTS repo_status_overrides (
    repo_id          TEXT PRIMARY KEY REFERENCES repo_registry(repo_id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'dmca_removed', 'relocated', 'archived', 'private', 'unreachable')),
    is_manual_lock   INTEGER NOT NULL DEFAULT 0 CHECK (is_manual_lock IN (0, 1)),
    reason           TEXT NOT NULL DEFAULT '',
    set_by           TEXT NOT NULL DEFAULT 'system',
    updated_at       INTEGER NOT NULL
);

-- Pinned canonical anchor states & gutted-head protection floors.
CREATE TABLE IF NOT EXISTS anchor_pins (
    anchor_id           TEXT PRIMARY KEY, -- backbone node id (e.g. 'vodka') or 'custom:<label_lower>'
    repo_id             TEXT NOT NULL REFERENCES repo_registry(repo_id),
    oid_algo            TEXT NOT NULL DEFAULT 'sha1' CHECK (oid_algo IN ('sha1', 'sha256', 'snap_v1')),
    pinned_commit_sha   TEXT NOT NULL,
    source_file_count   INTEGER NOT NULL CHECK (source_file_count >= 0),
    total_tokens        INTEGER NOT NULL CHECK (total_tokens >= 0),
    gutted_floor_ratio  REAL NOT NULL DEFAULT 0.50 CHECK (gutted_floor_ratio > 0.0 AND gutted_floor_ratio <= 1.0),
    pinned_by           TEXT NOT NULL DEFAULT 'system',
    pinned_at           INTEGER NOT NULL
);

-- Durable per-occurrence witness receipts (preserves earliest observed_at + host-attested ref push_ts across rebuilds).
-- `host_push_ts` MUST be a host-attested push or ref-update timestamp, NEVER git author/committer date or repo_created_at.
CREATE TABLE IF NOT EXISTS witness_receipts (
    repo_id               TEXT NOT NULL,
    oid_algo              TEXT NOT NULL DEFAULT 'sha1',
    object_kind           TEXT NOT NULL DEFAULT 'commit' CHECK (object_kind IN ('commit', 'blob')),
    object_sha            TEXT NOT NULL,
    earliest_observed_at  INTEGER NOT NULL,
    host_push_ts          INTEGER,
    witness_source        TEXT NOT NULL DEFAULT 'live_fetch'
                          CHECK (witness_source IN ('live_fetch', 'host_push_api', 'seed_report', 'cache_backfill', 'curated')),
    PRIMARY KEY (repo_id, oid_algo, object_kind, object_sha)
);

-- Durable DeepSeek AI result cache (survives provenance index/epoch rebuilds; never re-burns paid LLM calls).
-- Keyed by model_id + prompt_schema_version + content/diff digests so prompt upgrades cleanly invalidate.
CREATE TABLE IF NOT EXISTS ai_results (
    kind                   TEXT NOT NULL CHECK (kind IN ('default_settings', 'novel_features', 'deep_audit', 'dev_remediation')),
    model_id               TEXT NOT NULL,
    prompt_schema_version  TEXT NOT NULL,
    parent_content_digest  TEXT NOT NULL DEFAULT '',
    diff_digest            TEXT NOT NULL,
    result_json            TEXT NOT NULL,
    created_at             INTEGER NOT NULL,
    PRIMARY KEY (kind, model_id, prompt_schema_version, parent_content_digest, diff_digest)
);

-- Bounded quarantined auto-discovery queue (host-API parent + 1-hop allowlisted mirrors only; NO .gitmodules; 0 LLM).
CREATE TABLE IF NOT EXISTS discovery_queue (
    repo_id           TEXT PRIMARY KEY,
    url               TEXT NOT NULL,
    source_repo_id    TEXT NOT NULL,
    discovered_via    TEXT NOT NULL CHECK (discovered_via IN ('quarantined_parent', 'quarantined_mirror')),
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ingested', 'rejected', 'dmca_paused')),
    attempts          INTEGER NOT NULL DEFAULT 0,
    enqueued_at       INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
```

**`authoritative_inputs_digest` (16-hex SHA-256 prefix):**
Computed deterministically over canonical JSON of:
1. `BACKBONE_NODES` + `TIER0_CURATED_PRIORS` static table digest,
2. Sorted `(repo_id, status, is_manual_lock)` from `repo_status_overrides`,
3. Sorted `(from_repo_key, to_repo_key, reason)` from `repo_relocations`,
4. Sorted `(pair_key, decision, canonical_key, merged_key)` from `repo_merge_decisions`,
5. Sorted `(anchor_id, repo_id, oid_algo, pinned_commit_sha)` from `anchor_pins`,
6. Sorted `(label.lower(), repo_slug)` from `validator_anchors`.

### 1.4 `/data/axion-provenance.db` DDL (Durable Ingestion Tables + Disposable Derived Views)

> [!IMPORTANT]
> **Explicit Durable vs Disposable Split:**
> - **Durable ingestion tables (NEVER dropped on index/epoch rebuild):** `commits`, `repo_commit_heads`, `commit_tree_paths`, `blobs`, `blob_occurrences`, `blob_scan_findings`. Unreachable/DMCA'd repos retain their last ingested `fp_version` across `fp_version` bumps; `kgram_index` compares k-grams ONLY between blobs of matching `fp_version` (older blobs fall back to `blob_exact` / `line_multiset`).
> - **Disposable/rebuildable derived indexes & read-models:** `kgram_index`, `idf_clusters`, `idf_stoplist`, `provenance_edges`, `materialized_builds`, `materialized_lineage`.

```sql
CREATE TABLE IF NOT EXISTS provenance_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Keys: 'provenance_epoch' ("{corpus_seq}:{fp_version}:{authoritative_inputs_digest}"),
--       'corpus_seq', 'fp_version' ('1'), 'idf_cluster_epoch'.

-- [DURABLE] Git commit DAG nodes. Synthetic archive-wrapper commits (is_synthetic_archive = 1) are NEVER
-- traversed by Tier 1 `dag` relatedness or merge-base queries.
CREATE TABLE IF NOT EXISTS commits (
    oid_algo              TEXT NOT NULL DEFAULT 'sha1' CHECK (oid_algo IN ('sha1', 'sha256', 'snap_v1')),
    commit_sha            TEXT NOT NULL,
    parents_json          TEXT NOT NULL DEFAULT '[]',
    tree_sha              TEXT NOT NULL DEFAULT '',
    author_ts             INTEGER NOT NULL DEFAULT 0,
    commit_ts             INTEGER NOT NULL DEFAULT 0,
    is_synthetic_archive  INTEGER NOT NULL DEFAULT 0 CHECK (is_synthetic_archive IN (0, 1)),
    PRIMARY KEY (oid_algo, commit_sha)
);

-- [DURABLE] Per-repo branch heads & ingestion completeness markers (committed LAST after occurrences).
CREATE TABLE IF NOT EXISTS repo_commit_heads (
    repo_id                    TEXT NOT NULL,
    branch                     TEXT NOT NULL,
    oid_algo                   TEXT NOT NULL DEFAULT 'sha1',
    head_sha                   TEXT NOT NULL,
    is_default_branch          INTEGER NOT NULL DEFAULT 1 CHECK (is_default_branch IN (0, 1)),
    history_complete           INTEGER NOT NULL DEFAULT 0 CHECK (history_complete IN (0, 1)),
    ancestor_closure_complete  INTEGER NOT NULL DEFAULT 0 CHECK (ancestor_closure_complete IN (0, 1)),
    commit_horizon             INTEGER NOT NULL DEFAULT 0,
    observed_at                INTEGER NOT NULL,
    host_push_ts               INTEGER,
    validation_count           INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (repo_id, branch)
);
CREATE INDEX IF NOT EXISTS idx_repo_heads_sha ON repo_commit_heads (oid_algo, head_sha);

-- [DURABLE] Full committed path list (source + non-source) per commit for offline replacement-asset/binary checks.
CREATE TABLE IF NOT EXISTS commit_tree_paths (
    repo_id       TEXT NOT NULL,
    oid_algo      TEXT NOT NULL DEFAULT 'sha1',
    commit_sha    TEXT NOT NULL,
    paths_zjson   BLOB NOT NULL, -- zlib-compressed JSON array of committed file paths
    PRIMARY KEY (repo_id, oid_algo, commit_sha)
);

-- [DURABLE] Content-addressed blobs stored ONCE globally across all repos/forks.
-- `raw_winnow_spans` & `norm_winnow_spans`: packed little-endian `<QII` records (16 bytes each):
--     (uint64 hash64, uint32 start_token, uint32 end_token), sorted by (start_token, end_token, hash64).
-- `line_spans`: packed little-endian `<QII` records (16 bytes/meaningful line):
--     (uint64 blake2b8_line_digest, uint32 line_start_token, uint32 line_end_token) for v1 snapshot fallback.
CREATE TABLE IF NOT EXISTS blobs (
    oid_algo          TEXT NOT NULL DEFAULT 'sha1',
    blob_sha          TEXT NOT NULL,
    fp_version        INTEGER NOT NULL,
    byte_len          INTEGER NOT NULL,
    lang              TEXT NOT NULL,
    is_denom_source   INTEGER NOT NULL CHECK (is_denom_source IN (0, 1)),
    token_count       INTEGER NOT NULL CHECK (token_count >= 0), -- meaningful pre-normalization token count
    raw_winnow_spans  BLOB NOT NULL,
    norm_winnow_spans BLOB NOT NULL,
    line_spans        BLOB NOT NULL,
    PRIMARY KEY (oid_algo, blob_sha, fp_version)
);

-- [DURABLE] Per-blob deterministic scanner hit spans (enables offline epoch recompute of inherited vs novel findings without re-cloning).
CREATE TABLE IF NOT EXISTS blob_scan_findings (
    oid_algo        TEXT NOT NULL DEFAULT 'sha1',
    blob_sha        TEXT NOT NULL,
    scanner_version INTEGER NOT NULL,
    detector        TEXT NOT NULL, -- 'dmca_name'|'dmca_credit'|'license'|'security'|'compat'
    start_token     INTEGER NOT NULL DEFAULT 0,
    end_token       INTEGER NOT NULL DEFAULT 0,
    finding_json    TEXT NOT NULL,
    PRIMARY KEY (oid_algo, blob_sha, scanner_version, detector, start_token, end_token)
);

-- [DURABLE] Relational occurrences linking repos/commits/paths to content-addressed blobs with per-occurrence witness times.
-- `trust_tier`: 0 = curated/backbone, 1 = verified non-quarantined repo, 2 = quarantined discovery repo.
CREATE TABLE IF NOT EXISTS blob_occurrences (
    repo_id       TEXT NOT NULL,
    oid_algo      TEXT NOT NULL DEFAULT 'sha1',
    commit_sha    TEXT NOT NULL,
    path          TEXT NOT NULL,
    blob_sha      TEXT NOT NULL,
    observed_at   INTEGER NOT NULL,
    host_push_ts  INTEGER,
    trust_tier    INTEGER NOT NULL DEFAULT 1 CHECK (trust_tier IN (0, 1, 2)),
    PRIMARY KEY (repo_id, oid_algo, commit_sha, path)
);
CREATE INDEX IF NOT EXISTS idx_blob_occ_sha ON blob_occurrences (oid_algo, blob_sha, trust_tier, observed_at);
CREATE INDEX IF NOT EXISTS idx_blob_occ_repo_commit ON blob_occurrences (repo_id, oid_algo, commit_sha);

-- [DISPOSABLE] Inverted k-gram posting index (`channel`: 0 = raw, 1 = norm).
CREATE TABLE IF NOT EXISTS kgram_index (
    fp_version  INTEGER NOT NULL,
    channel     INTEGER NOT NULL CHECK (channel IN (0, 1)),
    hash64      INTEGER NOT NULL,
    oid_algo    TEXT NOT NULL,
    blob_sha    TEXT NOT NULL,
    PRIMARY KEY (fp_version, channel, hash64, oid_algo, blob_sha)
) WITHOUT ROWID;

-- [DISPOSABLE] Phase A frozen direction-agnostic cluster assignments (Tier 0 + positive Tier 1 dag + host_fork; quarantined excluded).
CREATE TABLE IF NOT EXISTS idf_clusters (
    idf_cluster_epoch TEXT NOT NULL,
    repo_id           TEXT NOT NULL,
    cluster_id        TEXT NOT NULL,
    evidence_source   TEXT NOT NULL CHECK (evidence_source IN ('curated', 'dag', 'host_fork', 'singleton')),
    PRIMARY KEY (idf_cluster_epoch, repo_id)
);

-- [DISPOSABLE] Phase A frozen cluster-scoped stoplist.
CREATE TABLE IF NOT EXISTS idf_stoplist (
    idf_cluster_epoch TEXT NOT NULL,
    channel           INTEGER NOT NULL CHECK (channel IN (0, 1)),
    hash64            INTEGER NOT NULL,
    cluster_df        INTEGER NOT NULL,
    reason            TEXT NOT NULL CHECK (reason IN ('cross_cluster_df', 'intra_repo_boilerplate')),
    PRIMARY KEY (idf_cluster_epoch, channel, hash64)
) WITHOUT ROWID;

-- [DISPOSABLE] Computed pairwise attribution & lineage edges for the active provenance_epoch.
CREATE TABLE IF NOT EXISTS provenance_edges (
    provenance_epoch              TEXT NOT NULL,
    child_repo_id                 TEXT NOT NULL,
    child_commit_sha              TEXT NOT NULL,
    parent_repo_id                TEXT NOT NULL,
    parent_commit_sha             TEXT NOT NULL,
    role                          TEXT NOT NULL
                                  CHECK (role IN ('primary', 'horizontal', 'mirror', 'co_origin', 'indeterminate')),
    evidence_class                TEXT NOT NULL
                                  CHECK (evidence_class IN ('curated', 'host_fork', 'dag', 'blob_exact', 'kgram_dual', 'line_multiset')),
    scope_annotation              TEXT NOT NULL DEFAULT ''
                                  CHECK (scope_annotation IN ('', 'contained_in', 'partial_component')),
    shared_tokens                 INTEGER NOT NULL,
    denom_tokens                  INTEGER NOT NULL,
    shared_pct                    REAL NOT NULL,
    exclusive_tokens              INTEGER NOT NULL,
    exclusive_pct                 REAL NOT NULL,
    shared_files                  INTEGER NOT NULL,
    denom_files                   INTEGER NOT NULL,
    containment_child_in_parent   REAL,
    containment_parent_in_child   REAL,
    merge_base_shas_json          TEXT NOT NULL DEFAULT '[]',
    backdated_commits             INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provenance_epoch, child_repo_id, parent_repo_id, role)
);

-- [DISPOSABLE] O(1) async read-model for `/api/builds`, `/api/builds/detail`, `/report/*`, and Fluxer embeds.
-- Older-epoch rows continue serving stamped with their provenance_epoch while background queue recomputes.
CREATE TABLE IF NOT EXISTS materialized_builds (
    repo_id            TEXT PRIMARY KEY,
    provenance_epoch   TEXT NOT NULL,
    status             TEXT NOT NULL,
    verdict            TEXT NOT NULL,
    is_mod             INTEGER NOT NULL DEFAULT 0,
    quarantined        INTEGER NOT NULL DEFAULT 0,
    collapsed_into     TEXT,
    fidelity           INTEGER,
    dmca_risk          INTEGER,
    novel_pct          REAL,
    primary_family     TEXT NOT NULL,
    parent_node        TEXT,
    lineage_state      TEXT NOT NULL,
    last_validated_at  INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    summary_json       TEXT NOT NULL,
    detail_json        TEXT NOT NULL,
    etag               TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mat_builds_list
    ON materialized_builds (quarantined, collapsed_into, last_validated_at DESC, repo_id ASC);
CREATE INDEX IF NOT EXISTS idx_mat_builds_family
    ON materialized_builds (primary_family, novel_pct DESC);

-- [DISPOSABLE] O(1) async read-model for `/api/lineage`.
CREATE TABLE IF NOT EXISTS materialized_lineage (
    provenance_epoch  TEXT PRIMARY KEY,
    generated_at      TEXT NOT NULL,
    payload_json      TEXT NOT NULL,
    etag              TEXT NOT NULL
);
```

### 1.5 Zero-Loss First-Boot Backfill Sequence

On startup, if `repo_registry` is empty while `repo_ledger` / `bot/seed_reports/` has rows, run one idempotent backfill transaction before opening the HTTP listener:
1. **Seed Reports First:** Load all `bot/seed_reports/*.json` so DMCA-removed Core landmarks receive their authentic GitHub `head_sha` (see §3.1) and full sanitized findings.
2. **Import `repo_ledger` -> `repo_registry` + `repo_status_overrides` + `repo_endpoints`:** Recover exact-case Radicle Base58 RIDs (`rad:<exactCaseRid>`), merge any duplicate lowercased Radicle rows, and lock `dmca_removed`/`relocated` rows (`is_manual_lock = 1`) when backed by `seed_reports`, `anchor_snapshots`, or `repo_relocations`.
3. **Seed `witness_receipts`:** For every row in `validation_cache` / `repo_ledger` with a real `head_sha` (excluding synthetic `73afd1de054b6b00f0b637fc9bb53c6fb2ebde62`), insert `earliest_observed_at = min(stored_at, last_validated_at)` with `witness_source = 'cache_backfill'`.
4. **Seed `materialized_builds`:** Populate under `provenance_epoch = "0:0:legacy-backfill"` so `/api/builds`, `/api/lineage`, and `/report/*` serve 100% of existing reports immediately while background ingestion upgrades reachable repos + Snapshot v2s to `fp_version = 1`.

---

## 2. Contract 2 — `fp_version = 1` Lexer, Normalization, Winnowing & Directionality Constants

### 2.1 File Classification, Byte Ceiling & Priority Streaming Order

- **Byte-first ceiling:** Check raw Git blob byte size **before** UTF-8 decoding. Blobs with `byte_len > 8_388_608` (8 MiB) or containing `\x00` within the first `8192` bytes are treated as binary (`token_count = 0`, skipped from lexer). Remaining text blobs decode once via `.decode("utf-8", "replace")`.
- **Denominator-Eligible Runtime Source (`FINGERPRINT_SOURCE_EXTS`):**
  - Included: `.rs`, `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp`, `.hxx`, `.inl`, `.cs`, `.py`, `.ts`, `.tsx`, `.js`, `.jsx`, `.slint`, `.go`, `.zig`, `.swift`, `.m`, `.mm`, `.lua`.
  - Excluded (`is_denom_source = 0`, `0` token weight): vendored dirs (`_VENDORED_DIR_RE`), shader dumps/replacement assets (`_SHADER_SOURCE_EXTS`, `_REPLACEMENT_OVERLAP_DIR_RE`), dedicated tests/benches/examples/fixtures, and manifests/configs/scripts/docs (still hashed for `default_settings` invalidation and scanned by compliance scanners).
  - **Intra-repo blob dedupe:** Identical `(oid_algo, blob_sha)` values across duplicated subtrees count once (shallowest, lexicographically earliest path).
- **Priority Blob-Read Schedule (fixes `00_data/` 80 MiB eviction):**
  1. **Band P0 (Manifests, configs & launch scripts):** Read first (`<= 8 MiB`).
  2. **Band P1 (Denominator-eligible runtime source):** Sorted by `(0 if path starts with crates/|src/|apps/ else 1, path.count('/'), path)`, streamed in batches of 64 blobs (`<= 32 MiB` peak batch RAM, `256 MiB` source cap); raw text discarded immediately after emitting winnowed spans + `blob_scan_findings`.
  3. **Band P2 (Shaders, docs, tests, remaining text):** Streamed in `16 MiB` batches through `NameScan`, DMCA-credit, copyleft, and security regexes.

### 2.2 Token Lexer & Dual-Channel Normalization (`fp_version = 1`)

1. **Language-Aware State-Machine Lexers (`rust`, `c_like`, `python`, `lua`):**
   - Properly lex Rust raw strings (`r#"..."#`), lifetimes vs char literals (`'"'`, `'{'`), nested block comments (`/* /* */ */`), C++ raw strings `R"d(...)d"`, and Python triple quotes.
   - Strip comments/whitespace, and excise Rust `#[cfg(test)]` / `#[test]` blocks at the **token** level (balanced `{`/`}` tokens).
   - **Zero-Token File Invariant:** Any file with `0` meaningful pre-normalization tokens gets **`0` weight** in all overlap numerators and denominators (even if `blob_sha` matches identically).
2. **Channel 0 (`raw` tokens):** Canonical punctuation/operators; numeric literals strip `_` separators while keeping exact value/base (preserving hardware registers/magic constants); strings `<= 32` chars verbatim, `> 32` chars `"STR:" + blake2b_hex_12`; identifiers verbatim.
3. **Channel 1 (`norm` tokens — selective normalization):**
   - Strip known/repo/Cargo package prefixes `<p>_` -> `<pkg>_<remainder>` (`remainder >= 3` chars).
   - **Preserved verbatim:** Keywords, primitive types, `ALL_CAPS` constants (`len >= 3`), `PascalCase` types/traits/COM interfaces, external SDK/API prefixes (`vk`, `Vk`, `VK_`, `d3d`, `D3D`, `DXGI`, `Xam`, `Nt`, `Rtl`, `wgpu`, `MTL`, `objc_`, `pthread_`, `epoll_`, `ioctl`), `extern "C"`/`"system"` ABI strings, small powers-of-two (`0,1,2,4,8,16,32,64`), and hex constants `0x[0-9a-fA-F]{3,}`.
   - **Normalized:** Remaining lowercase/`snake_case`/`camelCase` identifiers -> `$FN` (when followed by `(` or `!(`) or `$VAR`; other strings -> `$STR`; other decimal literals -> `$NUM`.

### 2.3 Exact Constants Table (`fp_version = 4`, v6-Aligned + Storage-Hardened)

| Constant | Value | Purpose |
|---|---|---|
| `FP_VERSION` | `4` | Schema/fingerprint epoch stamp (`W=16`, robust winnowing, `AXW<k>`/`AXZ\0` compressed spans, dual-channel `blob_id` `kgram_index`) |
| `KGRAM_K` | `13` tokens | Token k-gram width (`[i, i + 13)`) |
| `KGRAM_HASH` | `blake2b(digest_size=8)` | Little-endian `uint64` over `\x00`-joined `13` tokens |
| `WINNOW_W` | `16` k-grams | Robust winnowing window (keeps prior min in range unless strictly `<`, preventing periodic-table tie bloat); guarantees single-span match at `>= 28` tokens (`K + W - 1`), `~40–60`-token `M=3` colinear floor |
| `SMALL_FILE_MIN_TOKENS` | `13` tokens | Files with `13..28` tokens emit 1 global min k-gram; `1..12` match only via `blob_exact` |
| `IDF_CLUSTER_FRACTION` | `0.60` (min `> 3`) | Stoplist any `hash64` in `> max(3, ceil(0.60 * total_trusted_clusters))` Phase A clusters (both channels `0` & `1`) |
| `IDF_MAX_INTRA_REPO_BLOBS` | `32` blobs | Stoplist intra-repo boilerplate repeated across `> 32` distinct blobs in one repo |
| `MIN_CONTIGUOUS_RUN_M` | `3` spans | Minimum colinear non-stoplisted winnowed fingerprints to seed a `kgram_dual` match |
| `MAX_RUN_GAP_TOKENS` | `32` tokens | Maximum uncovered token gap between adjacent fingerprints inside one colinear run |
| `MIN_MATCH_SPAN_TOKENS` | `28` tokens | Minimum merged `[start_token, end_token)` length for a `kgram_dual` match |
| `V1_LINE_MAX_DOC_FREQ` | `3` blobs | Legacy v1 `line_multiset` intra-snapshot distinctiveness cap (requires `>= 10` source blobs) |
| `V1_LINE_CORPUS_MIN_HITS` | `6` lines | Legacy v1 corpus-fallback minimum matched distinctive lines (`+ >= 0.25` target line ratio; longest contiguous runs credited first when snapshot multiplicity < target hits) |
| `BACKDATED_SLACK_SECS` | `86_400` (24h) | Flag non-Tier-1 commits with `commit_ts < lower_bound(repo) - 86_400` ONLY when corroborated by witness order |
| `PRIMARY_FAMILY_MIN_PCT` | `15.0%` | Minimum primary-family token share to place build under a Core family (`5.0..14.9%` -> `partial`) |
| `HORIZONTAL_BADGE_MIN_PCT` | `5.0%` | Minimum horizontal family share to emit a top-level horizontal-port badge |

### 2.4 v6 Directionality Rules (Zero Heuristic Flips)

1. **Positive Tier 1 `dag` relatedness:** Any shared `(oid_algo, commit_sha)` under `GIT_NO_REPLACE_OBJECTS=1` (excluding `SYNTHETIC_ARCHIVE_COMMITS`) proves positive relatedness, regardless of `.git/shallow`. `history_complete` / `ancestor_closure_complete` gate ONLY negative stops (`rev-list HEAD --not <known_complete_heads>`), shallow-boundary root claims, and asserting non-relatedness.
2. **Temporal direction precedence:**
   - **(1) Tier 0** curated attested priors
   - **(2) `host_fork`** (same-host verified GitHub `parent` / GitLab `forked_from_project`)
   - **(3) Identical heads** (`A.HEAD == B.HEAD` with no Tier 0 / `host_fork`) -> `mirror_co_origin`
   - **(4) Strict non-overlapping time-window separation (Tier 2):** `A` is earlier than `B` **only if** `upper_bound(A, S_AB) < lower_bound(B)`, where `upper_bound(A, S_AB)` is the earliest attested per-occurrence receipt (`min(observed_at, host_push_ts)`) of the shared merge-base commit or matched `A`-blobs carrying `S_AB`, and `lower_bound(B) = min(created_at)` across `B`'s relocation chain.
   - **(5) Overlapping windows:** Always emit **`indeterminate_co_origin`** (or `unknown_external_origin` when no earlier corpus witness exists) — NEVER promote to a parent edge. Asymmetric containment annotates **non-directional scope only** (`contained_in` vs `partial_component`).

---

## 3. Contract 3 — Snapshot v2 Format & Complete 19-Snapshot Tier 0 Seed Table

### 3.1 Critical Empirical Data Guard (`73afd1de054b6b00f0b637fc9bb53c6fb2ebde62`)

> [!WARNING]
> **Live Data Hazard Verified in `bot/anchor_snapshots/`:**
> Ten of the 19 existing v1 `.json.gz` snapshots (`brcly__tuxbox`, `fxceless__victory-fork`, `ivall__xcl`, `loopersalty__anyxboxx`, `marvisak__victory`, `projectleonida__mandy`, `r0y00__xbox2windows`, `readmet3xt-lab__foxhound`, `reterrydavis__revictory`, `stellarr-studio__kelvaroq`) share the **exact same synthetic archive-container commit SHA `73afd1de054b6b00f0b637fc9bb53c6fb2ebde62`**, while their per-file `blob_sha`s are authentic and 7 of those 10 have their real GitHub `head_sha` preserved in `bot/seed_reports/*.json`.
>
> **Mandatory Ingestion Rule:** `SYNTHETIC_ARCHIVE_COMMITS = {"73afd1de054b6b00f0b637fc9bb53c6fb2ebde62"}` MUST NEVER be inserted as a shared git `commit_sha` in `commits`. Substitute the attested `head_sha` from Table 3.3 (or `"snap_v1:<repo_id>"` with `oid_algo = "snap_v1"` and `is_synthetic_archive = 1`) so unrelated Core roots can never false-collide in Tier 1 `dag` or `mirror_co_origin`.

### 3.2 Snapshot v2 Wire Format (`.snap2.json.gz`)

Stored on `/data/anchor_snapshots_v2/<safe_repo_id>__<commit12>.snap2.json.gz` using stdlib `gzip` + base64-packed `<QII` arrays (zero raw third-party source text):
- Fields: `version: 2`, `fp_version: 1`, `oid_algo`, `repo_id`, `slug`, `host`, `head_commit`, `captured_at`, `history_complete`, `commits: [[sha, parents, author_ts, commit_ts], ...]`, `spaced_anchors: [{"label", "commit"}]`, `source_blobs: [{"path", "blob_sha", "byte_len", "lang", "token_count", "raw_winnow_b64", "norm_winnow_b64", "line_spans_b64"}]`, `other_blobs: [[path, blob_sha, byte_len], ...]`.

### 3.3 Complete 19-Snapshot Tier 0 (`curated`) Seed Table

| # | Snapshot File (`.json.gz`) | Canonical `repo_id` | Backbone `node_id` | `family` | Curated `parent` | `merged_ancestors` | Rank | Attested `head_sha` / Snapshot OID | Source Mode |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `marvisak__victory` | `github.com/marvisak/victory` | `victory` | `victory` | `None` | `()` | `0` | `ebfd933a45c2119249748d04fc70d1b742aab014` *(seed_report; v1 had `73afd1de`)* | DMCA v1 (`blob_exact` + `line_multiset`) |
| 2 | `fxceless__victory-fork` | `github.com/fxceless/victory-fork` | `hyphenn` | `victory` | `victory` | `()` | `1` | `d527d3b78323b929b50aff39c537e405b9b30764` *(seed_report; v1 had `73afd1de`)* | DMCA v1 |
| 3 | `reterrydavis__revictory` | `github.com/reterrydavis/revictory` | `revictory` | `victory` | `hyphenn` | `()` | `2` | `dd307da3d8d33d38b29e1eb2dabd3cb9c9ac0967` *(seed_report; v1 had `73afd1de`)* | DMCA v1 |
| 4 | `rad__z2k8fticzsezb5pf9ydfk2ghy3v3b` | `rad:z2K8fticzSEZb5PF9YDFk2GHY3V3b` | `pengvin` | `victory` | `victory` | `()` | `1` | `868b0c824a88fde6517187d9b02a0397a2e3ffbc` | Live -> Snapshot v2 |
| 5 | `larpcity__larp` | `github.com/larpcity/larp` | `larp` | `victory` | `victory` | `()` | `1` | `82a3657af3d76bd4daaa305663344a59ff32d8b5` *(also seed `cab46927...`)* | DMCA v1 |
| 6 | `larp-more-better__larp-more-better` | `github.com/larp-more-better/larp-more-better` | `lmb` | `victory` | `larp` | `()` | `2` | `8e9044a022072158ce0f7ff0b7ecd2151727cf10` | DMCA v1 / Upgrade to v2 if reachable |
| 7 | `fablinoo/kelvaroq` *(backbone alias)* | `github.com/fablinoo/kelvaroq` | `kelvaroq_vodka` | `victory` | `larp` | `()` | `2` | *No dedicated v1 file; tracked if live/cached* | Tier 0 metadata node |
| 8 | `skuza-oss__vodka` | `github.com/skuza-oss/vodka` | `vodka` | `victory` | `larp` | `()` | `2` | `e71f45ab581e2a6e4562e3dd4413ee72a29add5b` *(also seed `bb92cef8...`)* | DMCA v1 |
| 9 | `skodar__cointosser` | `git.gtahub.st/skodar/cointosser` | `cointosser` | `victory` | `vodka` | `()` | `3` | `9defafee4e0b46765a5570410f801e10ba3e9fa3` | Live -> Snapshot v2 |
| 10 | `clemesbot1__vodka-continued` | `git.gtahub.st/clemesbot1/vodka-continued` | `vodka_continued` | `victory` | `vodka` | `('cointosser',)` | `4` | `0209b943fd2b52faa66b208bb5c160a4d9d41fc4` | Live -> Snapshot v2 |
| 11 | `trustno1__darner` | `git.gtahub.st/trustno1/darner` | `darner` | `victory` | `larp` | `('vodka', 'cointosser')` | `4` | `ff37fe3ab4c2653c641c1792d7e5d363b0c464c4` | Live -> Snapshot v2 |
| 12 | `larpsandwich__larpsandwich_native` | `git.gtahub.st/larpsandwich/larpsandwich_native` | `larpsandwich` | `victory` | `cointosser` | `()` | `4` | `e7430b2dfb331b952f47b5ff98c10cb7cc4ee318` | Live -> Snapshot v2 |
| 13 | `itsnotrexed__leonida` | `github.com/itsnotrexed/leonida` | `leonida` | `leonida` | `None` | `()` | `0` | `de4c37383cad386eaa851047628d7b92c51009c5` | DMCA v1 |
| 14 | `ivall__xcl` | `github.com/ivall/xcl` | `xcl` | `xcl` | `None` | `()` | `0` | `e99b0bdfcfa9a172c66a5be3b31f53a2940ed041` *(seed_report; v1 had `73afd1de`)* | DMCA v1 |
| 15 | `r0y00__xbox2windows` | `github.com/r0y00/xbox2windows` | `xbox2windows` | `xbox2windows` | `None` | `()` | `0` | `920565c98909278b8a694cd05f977f5ac8db78b4` *(seed_report; v1 had `73afd1de`)* | DMCA v1 |
| 16 | `brcly__tuxbox` | `github.com/brcly/tuxbox` | `tuxbox` | `tuxbox` | `None` | `()` | `0` | `9666c55024d3832313a28b1913ad3ba5c14f9e52` *(seed_report; v1 had `73afd1de`)* | DMCA v1 |
| 17 | `stellarr-studio__kelvaroq` | `github.com/stellarr-studio/kelvaroq` | `kelvaroq` | `kelvaroq` | `None` | `()` | `0` | `snap_v1:github.com/stellarr-studio/kelvaroq` *(`oid_algo='snap_v1'`; v1 had `73afd1de`)* | DMCA v1 |
| 18 | `projectleonida__mandy` | `github.com/projectleonida/mandy` | *(non-backbone)* | `leonida` | `leonida` | `()` | `1` | `snap_v1:github.com/projectleonida/mandy` *(`oid_algo='snap_v1'`)* | Archived v1 fork anchor |
| 19 | `loopersalty__anyxboxx` | `github.com/loopersalty/anyxboxx` | *(non-backbone)* | *(derived)* | *(derived)* | `()` | `1` | `snap_v1:github.com/loopersalty/anyxboxx` *(`oid_algo='snap_v1'`)* | Archived v1 fork anchor |
| 20 | `readmet3xt-lab__foxhound` | `github.com/readmet3xt-lab/foxhound` | *(non-backbone)* | *(derived)* | *(derived)* | `()` | `1` | `snap_v1:github.com/readmet3xt-lab/foxhound` *(`oid_algo='snap_v1'`)* | Archived v1 fork anchor |

---

## 4. Contract 4 — Read-Model -> Web UI & Fluxer Embed DTO Mapping

### 4.1 Exact 100.0% Interval-Union Partition & `v: 4` Composition Slices

For every denominator-eligible file `f` with `token_count > 0`:
1. Collect matched target `[start_token, end_token)` intervals across `blob_exact`, `kgram_dual`, and legacy `line_multiset`.
2. **Strict Precedence:** `primary` (pedigree `parent` + `merged_ancestors`, lowest `epoch_rank` first) > `horizontal` > `novel`.
3. **Zero Dust-Dumping:** Largest-Remainder display rounding to `0.1%` sums to `100.0%`. Sub-`0.5%` horizontal donors group into `{"v": 4, "id": "minor_shared", "label": "Minor Shared Upstream", "role": "horizontal_minor", "color": "#64748b", ...}` — never relabeled `"Original code"`. The `"original"` slice keeps `id: "original"`, `role: "original"` with label `"Not in Tracked Corpus (Novel)"`.

### 4.2 Backward-Compatible JSON Schema & New `lineage_state` Values

Every `GET /api/builds` and `GET /api/builds/detail` entry preserves 100% of existing keys and adds `repo_id`, `provenance_epoch`, and `lineage.{merged_parent_nodes, lineage_state, primary_evidence_class, history_complete, backdated_commits, co_origin_peers}`:
- `"attributed"`: Clear directional primary parent (`>= 15.0%` primary family share).
- `"backbone_self"`: Canonical backbone vertex (`own_backbone_node`).
- `"mirror_co_origin"`: Identical HEADs (`A.HEAD == B.HEAD`) with no Tier 0 / `host_fork`.
- `"indeterminate_co_origin"`: Overlapping time windows with no Tier 0 / `host_fork` (may carry non-directional `contained_in` scope annotation; never promoted to a parent edge).
- `"partial"`: `5.0% .. 14.9%` matched corpus tokens.
- `"unknown_external_origin"`: `< 5.0%` corpus match (honest UI wording: `"Not in Tracked Corpus (<5% overlap vs tracked repos)"`).
- `"unvalidated"`: `0` ingested source tokens and no snapshot.

### 4.3 `/api/builds` Pagination & `wave64_only` Invariant

- `GET /api/builds` reads pre-serialized `summary_json` from `materialized_builds` (no `limit=500` cap, optional cursor pagination `?limit=<1..500>&cursor=...`, instant `ETag`/`304`).
- **Unified `wave64_only` Invariant (Fixes Flaw #16):** Index table, `/report/*`, `/compare`, and Fluxer `_compat_summary_text` ALL read strictly **`bool(sp.get("wave64_only"))`** — NEVER `sp.wave64 && !sp.wave32`.

---

## 5. Implementation Module Boundaries

1. `bot/net_guard.py` — Unified SSRF/CGNAT/NAT64/6to4 unwrap, off-loop DNS, IP-pinned `httpx` transport, `git` `http.curloptResolve` probe (`git >= 2.37`) + fail-closed localhost `CONNECT` proxy fallback, `GIT_NO_LAZY_FETCH` probe (`git >= 2.44`), explicit trusted-proxy CIDR `X-Forwarded-For` parser, and bounded TTL/LRU rate limiter (used by `source_resolver.py`, `git_source.py`, `repo_validator.py`, `web_dashboard.py`, and `agent_tools.py:482`).
2. `bot/provenance/db.py` — `SQLiteWriterActor`, read-only pool, `/data` fail-closed guard, DDL init, WAL checkpoint/backup loop, and §1.5 first-boot backfill.
3. `bot/provenance/lexer.py` & `bot/provenance/fingerprint.py` — `fp_version = 1` state-machine lexers, token-level Rust `#[cfg(test)]` excision, dual-channel `raw`/`norm` normalizer, `K=13, W=8` winnowing, and `<QII` packing.
4. `bot/provenance/ingest.py` & `bot/provenance/snapshot_v2.py` — Bounded partial-clone ingestion, P0/P1/P2 priority blob streaming, `.snap2.json.gz` builder/loader, and Table 3.3 Tier 0/v1 loader (`73afd1de...` guard).
5. `bot/provenance/engine.py` — Phase A (non-circular direction-agnostic IDF cluster freeze) -> Phase B (`blob_exact`, `kgram_dual`, `line_multiset`, v6 strict time-window directionality) -> `[start_token, end_token)` `primary > horizontal > novel` interval-union partition -> `materialized_builds` & `materialized_lineage`.
6. `tests/test_provenance_differential.py` — Offline differential harness comparing legacy vs `bot/provenance/` across all `seed_reports`, `anchor_snapshots`, and adversarial fixtures.
