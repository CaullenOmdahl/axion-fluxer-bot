"""
Configuration loader for the Axion Fluxer Moderation & Help Desk Bot.

All secrets and IDs are supplied via environment variables (set in Railway)
so no credentials ever live in source control.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _csv_set(name: str, default: str = "") -> frozenset[str]:
    raw = os.environ.get(name, default)
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Config:
    """Immutable runtime configuration for the Axion Fluxer bot."""

    fluxer_bot_token: str
    fluxer_api_base: str = "https://api.fluxer.app/v1"
    guild_id: str = ""
    mod_log_channel_id: str = ""

    # Guild IDs where the bot is disabled (responds with a refusal when invoked)
    disabled_guild_ids: frozenset[str] = field(default_factory=frozenset)
    # Guild IDs where mod/plugin scans are refused (runner scans remain enabled)
    mod_scans_disabled_guild_ids: frozenset[str] = field(default_factory=frozenset)
    # Fluxer user IDs granted DM + full validate suite access (!validate, !help, !anchor)
    # without elevating their guild moderation/admin tier.
    validate_allowed_user_ids: frozenset[str] = field(default_factory=frozenset)

    # Role IDs that bypass automated link/attachment/AI moderation
    staff_role_ids: frozenset[str] = field(default_factory=frozenset)
    # Subset of staff that may also kick, ban, post as the bot and hand out community roles.
    # Left empty, Maintainers only get Moderator access (the safe direction to fail in).
    maintainer_role_ids: frozenset[str] = field(default_factory=frozenset)
    # Hardware Tester / Compute Donor: same bot access as Contributor, but no extra link rights
    tester_role_ids: frozenset[str] = field(default_factory=frozenset)
    # Role IDs allowed to post broader technical links & archives (e.g. Contributor+)
    contributor_role_ids: frozenset[str] = field(default_factory=frozenset)

    # Forum channel IDs (parent_id of threads) where the AI Help Desk answers
    help_forum_ids: frozenset[str] = field(default_factory=frozenset)

    # Verification & Mute role/channel IDs
    verify_channel_id: str = ""
    verified_role_id: str = ""
    muted_role_id: str = ""

    # Repo knowledge & GitHub API
    docs_dir: str = "/app/docs_public"
    github_repo: str = "CaullenOmdahl/Axion"
    github_token: str = ""
    # Our own repositories that anyone may `!validate` while they are private.
    validate_own_repos: frozenset[str] = frozenset()

    # DeepSeek V4.1 via Command Code Provider API (OpenAI-compatible endpoint)
    deepseek_api_key: str = ""
    deepseek_base_url: str = "https://api.commandcode.ai/provider/v1"
    deepseek_model: str = "deepseek/deepseek-v4.1-flash"

    # Persistence (mount a Railway volume at /data for durability across deploys)
    strike_db_path: str = "/tmp/axion-bot-strikes.db"
    memory_db_path: str = "/tmp/axion-bot-memory.db"
    provenance_db_path: str = "/tmp/axion-bot-provenance.db"
    snapshot_v2_dir: str = "/tmp/axion-anchor-snapshots-v2"

    # Hourly AI replies for a contributor; other tiers are set in main.AI_REPLIES_PER_HOUR
    helpdesk_max_per_hour: int = 12

    @classmethod
    def from_env(cls) -> "Config":
        token = os.environ.get("FLUXER_BOT_TOKEN", "").strip()
        if not token:
            raise RuntimeError("FLUXER_BOT_TOKEN environment variable is required")

        require_persistent = bool(
            os.environ.get("RAILWAY_ENVIRONMENT", "").strip()
            or os.environ.get("REQUIRE_PERSISTENT_DATA", "").strip() in ("1", "true", "TRUE", "yes")
        )
        default_dir = "/data" if (require_persistent or os.path.isdir("/data")) else "/tmp"
        strike_db = os.environ.get("STRIKE_DB_PATH", f"{default_dir}/axion-strikes.db" if default_dir == "/data" else "/tmp/axion-bot-strikes.db").strip()
        memory_db = os.environ.get("MEMORY_DB_PATH", f"{default_dir}/axion-memory.db" if default_dir == "/data" else "/tmp/axion-bot-memory.db").strip()
        provenance_db = os.environ.get("PROVENANCE_DB_PATH", f"{default_dir}/axion-provenance.db" if default_dir == "/data" else "/tmp/axion-bot-provenance.db").strip()
        snapshot_v2 = os.environ.get("SNAPSHOT_V2_DIR", f"{default_dir}/anchor_snapshots_v2" if default_dir == "/data" else "/tmp/axion-anchor-snapshots-v2").strip()

        # INVARIANT (persistent-data-guard): in production (Railway / REQUIRE_PERSISTENT_DATA=1),
        # fail closed if any durable DB or snapshot v2 path resolves under ephemeral `/tmp` or `/var/tmp`.
        if require_persistent:
            for env_name, raw_path in (
                ("STRIKE_DB_PATH", strike_db),
                ("MEMORY_DB_PATH", memory_db),
                ("PROVENANCE_DB_PATH", provenance_db),
                ("SNAPSHOT_V2_DIR", snapshot_v2),
            ):
                resolved = os.path.realpath(raw_path)
                if resolved in ("/tmp", "/var/tmp") or resolved.startswith(("/tmp/", "/var/tmp/")):
                    raise RuntimeError(
                        f"{env_name}={raw_path!r} resolves under ephemeral /tmp while persistent data is required"
                    )

        return cls(
            fluxer_bot_token=token,
            fluxer_api_base=os.environ.get("FLUXER_API_BASE", "https://api.fluxer.app/v1").rstrip("/"),
            guild_id=os.environ.get("FLUXER_GUILD_ID", "").strip(),
            disabled_guild_ids=_csv_set("DISABLED_GUILD_IDS"),
            mod_scans_disabled_guild_ids=_csv_set("MOD_SCANS_DISABLED_GUILD_IDS"),
            validate_allowed_user_ids=_csv_set("VALIDATE_ALLOWED_USER_IDS"),
            mod_log_channel_id=os.environ.get("MOD_LOG_CHANNEL_ID", "").strip(),
            staff_role_ids=_csv_set("STAFF_ROLE_IDS"),
            maintainer_role_ids=_csv_set("MAINTAINER_ROLE_IDS"),
            tester_role_ids=_csv_set("TESTER_ROLE_IDS"),
            contributor_role_ids=_csv_set("CONTRIBUTOR_ROLE_IDS"),
            help_forum_ids=_csv_set("HELP_FORUM_IDS"),
            verify_channel_id=os.environ.get("VERIFY_CHANNEL_ID", "").strip(),
            verified_role_id=os.environ.get("VERIFIED_ROLE_ID", "").strip(),
            muted_role_id=os.environ.get("MUTED_ROLE_ID", "").strip(),
            docs_dir=os.environ.get("DOCS_DIR", "/app/docs_public").strip(),
            github_repo=os.environ.get("GITHUB_REPO", "CaullenOmdahl/Axion").strip(),
            github_token=os.environ.get("GITHUB_TOKEN", "").strip(),
            validate_own_repos=frozenset(
                name.strip()
                for name in os.environ.get("VALIDATE_OWN_REPOS", os.environ.get("GITHUB_REPO", "CaullenOmdahl/Axion")).split(",")
                if name.strip()
            ),
            deepseek_api_key=os.environ.get("DEEPSEEK_API_KEY", "").strip(),
            deepseek_base_url=os.environ.get("DEEPSEEK_BASE_URL", "https://api.commandcode.ai/provider/v1").rstrip("/"),
            deepseek_model=os.environ.get("DEEPSEEK_MODEL", "deepseek/deepseek-v4.1-flash").strip(),
            strike_db_path=strike_db,
            memory_db_path=memory_db,
            provenance_db_path=provenance_db,
            snapshot_v2_dir=snapshot_v2,
            helpdesk_max_per_hour=int(os.environ.get("HELPDESK_MAX_PER_HOUR", "12")),
        )
