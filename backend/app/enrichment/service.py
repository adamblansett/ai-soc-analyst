import re
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit_event
from app.core.telemetry import record_ioc_enrichment
from app.correlation.models import Incident, SecurityAlert
from app.enrichment.models import IOCIndicator
from app.enrichment.schemas import MitreTechniqueOut
from app.enrichment.stix_taxii import parse_stix_bundle

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info)\b", re.I)

_THREAT_INTEL_CACHE: dict[str, tuple[str, float, str]] = {
    "185.220.101.45": ("malicious", 0.96, "Tor/C2 Exit Feed"),
    "45.155.205.91": ("malicious", 0.93, "Brute-Force Botnet Feed"),
    "c2-drop.evil-infra.xyz": ("malicious", 0.98, "ThreatFox C2 Cache"),
    "10.0.4.25": ("benign", 0.99, "Internal Vulnerability Scanner Allowlist"),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": (
        "suspicious",
        0.78,
        "Empty Payload Artifact Cache",
    ),
}

_MITRE_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("brute", "T1110", "Credential Access", "Brute Force"),
    ("failed login", "T1110", "Credential Access", "Brute Force"),
    ("impossible travel", "T1078", "Initial Access", "Valid Accounts"),
    ("mfa", "T1078", "Initial Access", "Valid Accounts"),
    ("powershell", "T1059", "Execution", "Command and Scripting Interpreter"),
    ("encodedcommand", "T1059", "Execution", "Command and Scripting Interpreter"),
    ("c2", "T1041", "Exfiltration", "Exfiltration Over C2 Channel"),
    ("exfil", "T1041", "Exfiltration", "Exfiltration Over C2 Channel"),
    ("role", "T1098", "Persistence", "Account Manipulation"),
    ("iam", "T1098", "Persistence", "Account Manipulation"),
)


def _classify_ioc(ioc_type: str, value: str) -> tuple[str, float, str]:
    cached = _THREAT_INTEL_CACHE.get(value.lower())
    if cached:
        return cached
    if ioc_type == "ip":
        if value.startswith(("10.", "192.168.", "127.")):
            return ("benign", 0.95, "RFC1918 Internal Range")
        return ("suspicious", 0.72, "External Unverified IP")
    if ioc_type == "domain":
        if value.endswith((".xyz", ".top", ".ru")):
            return ("malicious", 0.89, "High-Risk TLD Heuristic")
        return ("suspicious", 0.65, "Passive DNS Cache")
    if ioc_type == "cve":
        return ("malicious", 0.86, "NVD Vulnerability Feed")
    return ("suspicious", 0.70, "Local TI Cache")


def extract_mitre_mappings(text: str) -> list[MitreTechniqueOut]:
    """Deterministically map log/alert indicators to MITRE ATT&CK tactics and techniques."""
    lower = text.lower()
    seen: set[str] = set()
    mappings: list[MitreTechniqueOut] = []
    for kw, tech_id, tactic, name in _MITRE_RULES:
        if kw in lower and tech_id not in seen:
            seen.add(tech_id)
            mappings.append(
                MitreTechniqueOut(
                    technique_id=tech_id,
                    tactic=tactic,
                    name=name,
                    evidence=f"Matched indicator keyword '{kw}'.",
                )
            )
    if not mappings:
        mappings.append(
            MitreTechniqueOut(
                technique_id="T1082",
                tactic="Discovery",
                name="System Information Discovery",
                evidence="Baseline telemetry fallback.",
            )
        )
    return mappings


async def extract_and_store_iocs(
    db: AsyncSession,
    text: str,
    incident_id: str | None = None,
    actor: str = "ti-enricher",
) -> tuple[list[IOCIndicator], list[MitreTechniqueOut]]:
    """Extract IPv4, domains, hashes, and CVEs from text and enrich via local TI cache."""
    mitre = extract_mitre_mappings(text)
    primary_tactic = mitre[0].tactic
    primary_tech = mitre[0].technique_id

    candidates: list[tuple[str, str]] = []
    for ip in dict.fromkeys(_IPV4_RE.findall(text)):
        candidates.append(("ip", ip))
    for h64 in dict.fromkeys(_SHA256_RE.findall(text)):
        candidates.append(("sha256", h64.lower()))
    for h32 in dict.fromkeys(_MD5_RE.findall(text)):
        candidates.append(("md5", h32.lower()))
    for cve in dict.fromkeys(_CVE_RE.findall(text)):
        candidates.append(("cve", cve.upper()))
    for dom in dict.fromkeys(_DOMAIN_RE.findall(text)):
        candidates.append(("domain", dom.lower()))

    stored: list[IOCIndicator] = []
    for ioc_type, val in candidates:
        existing = (
            await db.execute(
                select(IOCIndicator).where(
                    IOCIndicator.value == val,
                    IOCIndicator.incident_id == incident_id,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            stored.append(existing)
            continue

        reputation, conf, source = _classify_ioc(ioc_type, val)
        ind = IOCIndicator(
            incident_id=incident_id,
            ioc_type=ioc_type,
            value=val,
            reputation=reputation,
            confidence=conf,
            intel_source=source,
            mitre_tactic=primary_tactic,
            mitre_technique=primary_tech,
            notes=f"Mapped to {primary_tactic} ({primary_tech}).",
        )
        db.add(ind)
        await db.flush()
        stored.append(ind)

    if stored:
        record_ioc_enrichment(len(stored), source="extract")
        await record_audit_event(
            db,
            actor=actor,
            action="iocs_enriched",
            entity_type="incident" if incident_id else "ioc_batch",
            entity_id=incident_id or stored[0].id,
            summary=f"Extracted and enriched {len(stored)} IOCs ({primary_tech}).",
            metadata={"values": [s.value for s in stored]},
        )
    await db.commit()
    for s in stored:
        await db.refresh(s)
    return stored, mitre


async def enrich_incident(
    db: AsyncSession, incident_id: str
) -> tuple[list[IOCIndicator], list[MitreTechniqueOut]]:
    """Aggregate all correlated alert logs for an incident and run IOC + MITRE enrichment."""
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    alerts = list(
        (
            await db.execute(
                select(SecurityAlert).where(SecurityAlert.incident_id == incident_id)
            )
        )
        .scalars()
        .all()
    )
    corpus = "\n".join(
        f"{a.title} {a.src_ip} {a.host} {a.username} {a.raw_log}" for a in alerts
    )
    return await extract_and_store_iocs(db, text=corpus, incident_id=incident_id)


async def sync_stix_bundle(
    db: AsyncSession,
    *,
    bundle: dict[str, Any],
    feed_name: str = "TAXII Threat Feed",
    incident_id: str | None = None,
    actor: str = "taxii-sync",
) -> tuple[int, list[IOCIndicator]]:
    """Parse STIX 2.1 indicators, warm threat-intel cache, and persist IOCIndicator rows."""
    try:
        items = parse_stix_bundle(bundle, default_feed_name=feed_name)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    stored: list[IOCIndicator] = []
    for item in items:
        val = str(item["value"])
        _THREAT_INTEL_CACHE[val.lower()] = (
            str(item["reputation"]),
            float(item["confidence"]),
            str(item["intel_source"]),
        )
        existing = (
            await db.execute(
                select(IOCIndicator).where(
                    IOCIndicator.value == val,
                    IOCIndicator.incident_id == incident_id,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            existing.reputation = str(item["reputation"])
            existing.confidence = float(item["confidence"])
            existing.intel_source = str(item["intel_source"])
            existing.mitre_tactic = str(item["mitre_tactic"])
            existing.mitre_technique = str(item["mitre_technique"])
            stored.append(existing)
            continue

        ind = IOCIndicator(
            incident_id=incident_id,
            ioc_type=str(item["ioc_type"]),
            value=val,
            reputation=str(item["reputation"]),
            confidence=float(item["confidence"]),
            intel_source=str(item["intel_source"]),
            mitre_tactic=str(item["mitre_tactic"]),
            mitre_technique=str(item["mitre_technique"]),
            notes=str(item["description"] or f"Synced via STIX feed '{feed_name}'."),
        )
        db.add(ind)
        await db.flush()
        stored.append(ind)

    if stored:
        record_ioc_enrichment(len(stored), source="stix_taxii")
        await record_audit_event(
            db,
            actor=actor,
            action="stix_feed_synced",
            entity_type="ioc_batch",
            entity_id=incident_id or stored[0].id,
            summary=f"Synced {len(stored)} STIX 2.1 indicators from '{feed_name}'.",
            metadata={"feed_name": feed_name, "count": len(stored)},
        )
    await db.commit()
    for row in stored:
        await db.refresh(row)
    return len(items), stored
