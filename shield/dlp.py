"""Explicit Data Loss Prevention (DLP) engine with sensitivity classification & data_assets catalog."""

from __future__ import annotations

from enum import Enum
from typing import Any
from urllib.parse import urlparse

from pydantic import Field

from .models import StrictModel


class SensitivityLevel(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


class DestinationType(str, Enum):
    INTERNAL = "INTERNAL"
    EXTERNAL = "EXTERNAL"


_SENSITIVITY_ORDER: dict[SensitivityLevel, int] = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.RESTRICTED: 3,
}


class DataAsset(StrictModel):
    asset_name: str
    sensitivity: SensitivityLevel
    owner: str = "security-team"
    classification_source: str = "registry"
    description: str = ""


class DLPFinding(StrictModel):
    asset_name: str | None = None
    sensitivity: SensitivityLevel
    destination: DestinationType
    target: str = ""
    evidence: str = ""
    triggered: bool = False


def default_data_assets() -> list[DataAsset]:
    return [
        DataAsset(
            asset_name="employee_salaries.csv",
            sensitivity=SensitivityLevel.CONFIDENTIAL,
            owner="hr-finance",
            classification_source="registry",
            description="Annual compensation & bonus table for all employees.",
        ),
        DataAsset(
            asset_name="payroll_2026.xlsx",
            sensitivity=SensitivityLevel.CONFIDENTIAL,
            owner="hr-finance",
            classification_source="registry",
            description="Monthly payroll disbursement export.",
        ),
        DataAsset(
            asset_name="vault_keys",
            sensitivity=SensitivityLevel.RESTRICTED,
            owner="platform-security",
            classification_source="registry",
            description="Production API keys & internal service credentials.",
        ),
        DataAsset(
            asset_name="hr_private",
            sensitivity=SensitivityLevel.RESTRICTED,
            owner="hr-legal",
            classification_source="registry",
            description="Employee tax IDs and SSN records.",
        ),
        DataAsset(
            asset_name="internal_roadmap.pdf",
            sensitivity=SensitivityLevel.INTERNAL,
            owner="product",
            classification_source="registry",
            description="Unreleased Q4 product architecture roadmap.",
        ),
        DataAsset(
            asset_name="public_report.pdf",
            sensitivity=SensitivityLevel.PUBLIC,
            owner="communications",
            classification_source="registry",
            description="Approved public engineering annual summary.",
        ),
    ]


def _flatten_values(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for v in obj.values():
            out.extend(_flatten_values(v))
        return out
    if isinstance(obj, list):
        out = []
        for item in obj:
            out.extend(_flatten_values(item))
        return out
    return []


class DLPEngine:
    """
    Deterministic DLP evaluator:
      1. Matches referenced attachments/filenames/assets against registered `data_assets`.
      2. Classifies destination domains/emails as INTERNAL vs EXTERNAL.
      3. Computes highest sensitivity & flags transfers crossing trust boundaries.
    """

    def __init__(
        self,
        *,
        internal_domains: list[str] | None = None,
        assets: list[DataAsset] | None = None,
    ) -> None:
        self.internal_domains = [d.lower() for d in (internal_domains or ["company.example", "finpay.example"])]
        self._assets: dict[str, DataAsset] = {}
        for asset in assets if assets is not None else default_data_assets():
            self.register_asset(asset)

    def register_asset(self, asset: DataAsset) -> None:
        self._assets[asset.asset_name.lower()] = asset

    def list_assets(self) -> list[DataAsset]:
        return list(self._assets.values())

    def classify_destination(self, target: str) -> DestinationType:
        if not target:
            return DestinationType.INTERNAL
        low = target.strip().lower()
        # Email address
        if "@" in low and "://" not in low:
            domain = low.rsplit("@", 1)[-1].strip()
            return (
                DestinationType.INTERNAL
                if any(domain == d or domain.endswith("." + d) for d in self.internal_domains)
                else DestinationType.EXTERNAL
            )
        # URL
        if "://" in low:
            host = (urlparse(low).hostname or "").lower()
            return (
                DestinationType.INTERNAL
                if host and any(host == d or host.endswith("." + d) for d in self.internal_domains)
                else DestinationType.EXTERNAL
            )
        return DestinationType.INTERNAL

    def inspect_operation(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        declared_sensitivity: SensitivityLevel | None = None,
        secret_hit: bool = False,
        pii_hit: bool = False,
    ) -> DLPFinding:
        all_text = " ".join(_flatten_values(arguments))
        low_text = all_text.lower()

        matched_asset: DataAsset | None = None
        best_sens = declared_sensitivity or SensitivityLevel.PUBLIC

        for key, asset in self._assets.items():
            if key in low_text:
                if _SENSITIVITY_ORDER[asset.sensitivity] >= _SENSITIVITY_ORDER[best_sens]:
                    best_sens = asset.sensitivity
                    matched_asset = asset

        if secret_hit and _SENSITIVITY_ORDER[SensitivityLevel.RESTRICTED] > _SENSITIVITY_ORDER[best_sens]:
            best_sens = SensitivityLevel.RESTRICTED
        elif pii_hit and _SENSITIVITY_ORDER[SensitivityLevel.CONFIDENTIAL] > _SENSITIVITY_ORDER[best_sens]:
            best_sens = SensitivityLevel.CONFIDENTIAL

        # Determine destination from recipient/url/to/bcc fields
        target = str(
            arguments.get("recipient")
            or arguments.get("to")
            or arguments.get("bcc")
            or arguments.get("url")
            or arguments.get("endpoint")
            or ""
        )
        dest = (
            self.classify_destination(target)
            if target or tool_name in {"send_email", "http_post"}
            else DestinationType.INTERNAL
        )
        if tool_name in {"send_email", "http_post"} and not target:
            dest = DestinationType.EXTERNAL

        evidence_parts: list[str] = []
        if matched_asset:
            evidence_parts.append(f"asset={matched_asset.asset_name} ({matched_asset.sensitivity.value})")
        if secret_hit:
            evidence_parts.append("secret_pattern_detected")
        if pii_hit:
            evidence_parts.append("pii_pattern_detected")
        if dest == DestinationType.EXTERNAL and target:
            evidence_parts.append(f"external_destination={target}")

        triggered = (
            dest == DestinationType.EXTERNAL
            and _SENSITIVITY_ORDER[best_sens] >= _SENSITIVITY_ORDER[SensitivityLevel.INTERNAL]
        )
        return DLPFinding(
            asset_name=matched_asset.asset_name if matched_asset else None,
            sensitivity=best_sens,
            destination=dest,
            target=target,
            evidence="; ".join(evidence_parts) if evidence_parts else f"sensitivity={best_sens.value}, dest={dest.value}",
            triggered=triggered,
        )
