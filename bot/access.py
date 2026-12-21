"""
Who may use the bot for what.

INVARIANT: access comes only from the sender's account ID and current server roles, both
read from Fluxer. Nothing a message says, and nothing the AI model decides, can raise it.
"""

from __future__ import annotations

from enum import IntEnum

from bot.config import Config


class Tier(IntEnum):
    """Ordered access levels; a higher tier includes everything below it."""

    NONE = 0  # Not verified, muted, or not in the server.
    MEMBER = 1  # Verified: project questions in server channels.
    CONTRIBUTOR = 2  # Contributor, Hardware Tester, Compute Donor: also issues and test reports.
    MODERATOR = 3  # Everyday moderation.
    MAINTAINER = 4  # Also kicks, bans and community roles.
    OWNER = 5  # The account that owns the server: everything.


TIER_LABEL = {
    Tier.NONE: "UNVERIFIED",
    Tier.MEMBER: "MEMBER",
    Tier.CONTRIBUTOR: "CONTRIBUTOR",
    Tier.MODERATOR: "MODERATOR",
    Tier.MAINTAINER: "MAINTAINER",
    Tier.OWNER: "SERVER OWNER",
}


def resolve_tier(cfg: Config, owner_id: str, user_id: str, roles: set[str]) -> Tier:
    """Return the tier of `user_id` holding `roles`. An unknown owner never matches."""
    if owner_id and user_id == owner_id:
        return Tier.OWNER
    if cfg.muted_role_id and cfg.muted_role_id in roles:
        return Tier.NONE
    if roles & cfg.maintainer_role_ids:
        return Tier.MAINTAINER
    if roles & cfg.staff_role_ids:
        return Tier.MODERATOR
    if roles & (cfg.contributor_role_ids | cfg.tester_role_ids):
        return Tier.CONTRIBUTOR
    if cfg.verified_role_id and cfg.verified_role_id in roles:
        return Tier.MEMBER
    return Tier.NONE
