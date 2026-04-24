"""Metric calculation for reports and trend snapshots."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List

from backend.metrics_contract import DEFAULT_SLA, SEVERITY_BUCKETS, empty_severity_counter, normalize_severity


def _safe_int(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except Exception:
        return default


@dataclass(frozen=True)
class CalcResult:
    snapshot_metrics: Dict[str, Any]
    ui_metrics: Dict[str, Any]


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except Exception:
        return None


def _pick_vuln_timestamp(vuln: Dict[str, Any]) -> datetime | None:
    # Common fields from various SBOM feeds.
    for key in ("created", "published", "updated"):
        dt = _parse_dt(vuln.get(key))
        if dt:
            return dt
    source = vuln.get("source") or {}
    if isinstance(source, dict):
        for key in ("published", "updated"):
            dt = _parse_dt(source.get(key))
            if dt:
                return dt
    return None


def calc_metrics(
    *,
    project_uuid: str,
    project_name: str,
    project_version: str,
    last_bom_import_ms: int | None,
    components: Dict[str, Dict[str, Any]],
    vulnerabilities: List[Dict[str, Any]],
    now: datetime,
) -> CalcResult:
    """Compute metrics for reporting and store snapshot-friendly metrics.

    Snapshot metrics are kept JSON-serializable and stable across versions.
    """
    total_components = len(components)

    # Vulnerability counts by severity (issue-level)
    vuln_by_sev = empty_severity_counter()
    sla_violations_by_sev = empty_severity_counter()
    sla_thresholds = DEFAULT_SLA.as_dict()
    for v in vulnerabilities:
        ratings = v.get("ratings") or []
        severities = [normalize_severity(r.get("severity")) for r in ratings]
        # If multiple ratings exist, treat vulnerability severity as max bucket.
        # Order by SEVERITY_BUCKETS priority.
        priority = {"unassigned": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        sev = max(severities or ["unassigned"], key=lambda s: priority.get(s, 0))
        vuln_by_sev[sev] += 1
        found_dt = _pick_vuln_timestamp(v)
        if found_dt and sev in sla_thresholds:
            try:
                age_days = int((now - found_dt.replace(tzinfo=None)).total_seconds() // 86400)
            except Exception:
                age_days = 0
            if age_days > int(sla_thresholds[sev]):
                sla_violations_by_sev[sev] += 1

    # Vulnerable components (component-level)
    vuln_components = [c for c in components.values() if c.get("vulnerabilities")]
    vuln_component_count = len(vuln_components)

    vuln_components_by_sev = empty_severity_counter()
    direct_vuln_components_by_sev = empty_severity_counter()
    transitive_vuln_components_by_sev = empty_severity_counter()

    for c in vuln_components:
        sev = normalize_severity(c.get("severity"))
        vuln_components_by_sev[sev] += 1
        if c.get("is_direct_dependency"):
            direct_vuln_components_by_sev[sev] += 1
        else:
            transitive_vuln_components_by_sev[sev] += 1

    direct_vuln_components = sum(direct_vuln_components_by_sev.values())
    transitive_vuln_components = sum(transitive_vuln_components_by_sev.values())

    # Fixability (simple heuristic): vulnerable components with known latest version different from current
    fixable_vuln_components = 0
    for c in vuln_components:
        last_v = str(c.get("last_version") or "").strip()
        cur_v = str(c.get("version") or "").strip()
        if last_v and cur_v and last_v != cur_v:
            fixable_vuln_components += 1

    # BOM freshness
    bom_age_days = None
    if last_bom_import_ms:
        try:
            bom_dt = datetime.fromtimestamp(int(last_bom_import_ms) / 1000)
            bom_age_days = int((now - bom_dt).total_seconds() // 86400)
        except Exception:
            bom_age_days = None

    snapshot = {
        "project_uuid": project_uuid,
        "project_name": project_name,
        "project_version": project_version,
        "captured_at": now.isoformat(),
        "components_total": total_components,
        "vulnerabilities_total": sum(vuln_by_sev.values()),
        "vulnerabilities_by_severity": vuln_by_sev,
        "vulnerable_components_total": vuln_component_count,
        "vulnerable_components_by_severity": vuln_components_by_sev,
        "direct_vulnerable_components_total": direct_vuln_components,
        "direct_vulnerable_components_by_severity": direct_vuln_components_by_sev,
        "transitive_vulnerable_components_total": transitive_vuln_components,
        "transitive_vulnerable_components_by_severity": transitive_vuln_components_by_sev,
        "fixable_vulnerable_components_total": fixable_vuln_components,
        "bom_age_days": bom_age_days,
        "sla_thresholds_days": sla_thresholds,
        "sla_violations_by_severity": sla_violations_by_sev,
        "sla_violations_total": sum(sla_violations_by_sev.values()),
    }

    # UI-friendly derived metrics
    vuln_component_ratio = (vuln_component_count / total_components) if total_components else 0.0
    ui = {
        "severity_buckets": SEVERITY_BUCKETS,
        "vulnerability_breakdown": vuln_by_sev,
        "vulnerable_component_breakdown": vuln_components_by_sev,
        "direct_breakdown": direct_vuln_components_by_sev,
        "transitive_breakdown": transitive_vuln_components_by_sev,
        "totals": {
            "components": total_components,
            "vulnerabilities": sum(vuln_by_sev.values()),
            "vulnerable_components": vuln_component_count,
            "vulnerable_component_ratio": vuln_component_ratio,
            "fixable_vulnerable_components": fixable_vuln_components,
            "sla_violations": sum(sla_violations_by_sev.values()),
        },
        "bom": {"age_days": bom_age_days},
        "sla": {
            "thresholds_days": sla_thresholds,
            "violations_by_severity": sla_violations_by_sev,
            "violations_total": sum(sla_violations_by_sev.values()),
        },
    }

    return CalcResult(snapshot_metrics=snapshot, ui_metrics=ui)


def diff_counters(current: Dict[str, int], previous: Dict[str, int]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for k in SEVERITY_BUCKETS:
        out[k] = _safe_int(current.get(k)) - _safe_int(previous.get(k))
    return out

