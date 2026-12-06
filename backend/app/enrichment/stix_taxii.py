import re
from typing import Any

_STIX_PATTERN_RE = re.compile(
    r"\[?\s*([a-z0-9\-_:.'\"]+)\s*=\s*'([^']+)'\s*\]?",
    re.IGNORECASE,
)


def _map_stix_observable(lhs: str, rhs: str) -> tuple[str, str] | None:
    key = lhs.strip().lower()
    val = rhs.strip()
    if "ipv4-addr" in key or "ipv6-addr" in key:
        return ("ip", val)
    if "domain-name" in key or "url:value" in key:
        dom = re.sub(r"^https?://", "", val, flags=re.IGNORECASE).split("/", 1)[0]
        return ("domain", dom.lower())
    if "sha-256" in key or "sha256" in key:
        return ("sha256", val.lower())
    if "md5" in key:
        return ("md5", val.lower())
    if "vulnerability" in key or val.upper().startswith("CVE-"):
        return ("cve", val.upper())
    return None


def parse_stix_bundle(
    bundle: dict[str, Any], *, default_feed_name: str = "STIX/TAXII Feed"
) -> list[dict[str, Any]]:
    """Extract normalized threat indicators from a STIX 2.1 bundle JSON payload."""
    if str(bundle.get("type", "")).lower() != "bundle":
        raise ValueError("Payload must be a STIX 2.1 bundle with type='bundle'.")

    objects = bundle.get("objects") or []
    if not isinstance(objects, list):
        raise ValueError("STIX bundle 'objects' must be a list.")

    extracted: list[dict[str, Any]] = []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        labels = [str(lb).lower() for lb in (obj.get("labels") or [])]
        conf_raw = obj.get("confidence", 85)
        try:
            confidence = round(max(0.0, min(float(conf_raw) / 100.0, 1.0)), 2)
        except (TypeError, ValueError):
            confidence = 0.85

        reputation = "malicious" if any(
            k in labels for k in ("malicious-activity", "c2", "compromised", "malware")
        ) or confidence >= 0.75 else "suspicious"

        kill_chain = obj.get("kill_chain_phases") or []
        tactic = "Command and Control"
        if isinstance(kill_chain, list) and kill_chain:
            phase = str(kill_chain[0].get("phase_name") or "").replace("-", " ").title()
            if phase:
                tactic = phase

        technique = str(obj.get("x_mitre_technique") or "T1071")
        feed_source = str(obj.get("name") or default_feed_name)[:120]

        for lhs, rhs in _STIX_PATTERN_RE.findall(pattern):
            mapped = _map_stix_observable(lhs, rhs)
            if mapped is None:
                continue
            ioc_type, value = mapped
            extracted.append(
                {
                    "ioc_type": ioc_type,
                    "value": value,
                    "reputation": reputation,
                    "confidence": confidence,
                    "intel_source": feed_source,
                    "mitre_tactic": tactic,
                    "mitre_technique": technique,
                    "description": str(obj.get("description") or "")[:300],
                }
            )
    return extracted
