"""Runtime settings (from Lambda environment variables) and the exclude-tag rule."""

from __future__ import annotations

import os
from dataclasses import dataclass

# Tag any resource with scanner:ignore = true and the scanner leaves it alone:
# no finding, no alert, no auto-fix. It is only counted as "suppressed".
IGNORE_TAG_KEY = "scanner:ignore"
_TRUE_VALUES = {"true", "yes", "1"}


def env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in _TRUE_VALUES


def tags_to_dict(tags) -> dict[str, str]:
    """Accept AWS's [{"Key": k, "Value": v}] form or a plain dict."""
    if not tags:
        return {}
    if isinstance(tags, dict):
        return {str(k): str(v) for k, v in tags.items()}
    return {t["Key"]: t.get("Value", "") for t in tags if "Key" in t}


def is_ignored(tags, key: str = IGNORE_TAG_KEY) -> bool:
    """True when the exclude tag is present with a truthy value (true/yes/1)."""
    value = tags_to_dict(tags).get(key)
    return value is not None and value.strip().lower() in _TRUE_VALUES


@dataclass(frozen=True)
class Config:
    table_name: str
    topic_arn: str
    remediator_function: str
    dry_run: bool
    regions: tuple[str, ...]
    retention_days: int = 90
    ignore_tag_key: str = IGNORE_TAG_KEY

    @classmethod
    def from_env(cls) -> Config:
        home_region = os.environ.get("AWS_REGION", "us-east-1")
        regions = tuple(r.strip() for r in os.environ.get("SCAN_REGIONS", "").split(",") if r.strip()) or (home_region,)
        return cls(
            table_name=os.environ["FINDINGS_TABLE"],
            topic_arn=os.environ.get("ALERT_TOPIC_ARN", ""),
            remediator_function=os.environ.get("REMEDIATOR_FUNCTION", ""),
            # Safe default: if the variable is missing, nothing gets changed
            dry_run=env_bool("DRY_RUN", True),
            regions=regions,
            retention_days=int(os.environ.get("FINDINGS_RETENTION_DAYS", "90")),
        )
