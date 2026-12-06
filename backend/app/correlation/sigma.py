from typing import Any

from pydantic import BaseModel, Field

_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class SigmaRuleSpec(BaseModel):
    rule_id: str
    title: str
    severity: str = "high"
    mitre_technique: str
    mitre_tactic: str
    description: str
    keywords_any: list[str] = Field(default_factory=list)
    keywords_all: list[str] = Field(default_factory=list)
    source_contains: str | None = None


class SigmaMatchOut(BaseModel):
    rule_id: str
    title: str
    severity: str
    mitre_technique: str
    mitre_tactic: str
    matched_terms: list[str]


BUILTIN_SIGMA_RULES: tuple[SigmaRuleSpec, ...] = (
    SigmaRuleSpec(
        rule_id="SIGMA-001",
        title="Suspicious Encoded PowerShell Execution",
        severity="high",
        mitre_technique="T1059.001",
        mitre_tactic="Execution",
        description="Detects encoded PowerShell flags commonly used in obfuscated payloads.",
        keywords_any=["-encodedcommand", "-enc ", "frombase64string", "invoke-expression"],
    ),
    SigmaRuleSpec(
        rule_id="SIGMA-002",
        title="Repeated Authentication Brute-Force Burst",
        severity="high",
        mitre_technique="T1110",
        mitre_tactic="Credential Access",
        description="Detects brute-force or password-spraying failures against identity providers.",
        keywords_any=["brute force", "failed login", "password spray", "invalid password burst"],
    ),
    SigmaRuleSpec(
        rule_id="SIGMA-003",
        title="Cloud IAM Role or Privilege Escalation",
        severity="critical",
        mitre_technique="T1098",
        mitre_tactic="Persistence",
        description="Detects policy attachments or AssumeRole/AdministratorAccess changes.",
        keywords_any=[
            "attachrolepolicy",
            "administratoraccess",
            "createaccesskey",
            "assumerole",
            "privilege escalation",
        ],
    ),
    SigmaRuleSpec(
        rule_id="SIGMA-004",
        title="Command-and-Control Beaconing to Suspicious TLD",
        severity="critical",
        mitre_technique="T1041",
        mitre_tactic="Exfiltration",
        description="Detects outbound DNS/HTTPS C2 indicators or high-risk TLD callbacks.",
        keywords_any=["c2-drop", ".evil", "beacon", "dns tunnel", "exfiltration"],
    ),
)


def highest_severity(current: str, candidate: str) -> str:
    """Return whichever severity level is higher."""
    if _SEV_RANK.get(candidate, 0) > _SEV_RANK.get(current, 0):
        return candidate
    return current


def evaluate_sigma_rules(
    event_text: str,
    *,
    metadata: dict[str, Any] | None = None,
    custom_rules: list[SigmaRuleSpec] | None = None,
) -> list[SigmaMatchOut]:
    """Deterministically evaluate telemetry text and metadata against Sigma detection rules."""
    meta = metadata or {}
    combined_meta = " ".join(str(v) for v in meta.values() if v)
    haystack = f"{event_text} {combined_meta}".lower()
    source_val = str(meta.get("source") or "").lower()

    matches: list[SigmaMatchOut] = []
    rules = list(BUILTIN_SIGMA_RULES) + list(custom_rules or [])
    for rule in rules:
        if rule.source_contains and rule.source_contains.lower() not in source_val:
            continue

        matched_terms: list[str] = []
        if rule.keywords_all:
            if not all(kw.lower() in haystack for kw in rule.keywords_all):
                continue
            matched_terms.extend(rule.keywords_all)

        if rule.keywords_any:
            hits = [kw for kw in rule.keywords_any if kw.lower() in haystack]
            if not hits:
                continue
            matched_terms.extend(hits)

        if matched_terms:
            matches.append(
                SigmaMatchOut(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    mitre_technique=rule.mitre_technique,
                    mitre_tactic=rule.mitre_tactic,
                    matched_terms=matched_terms,
                )
            )
    return matches
