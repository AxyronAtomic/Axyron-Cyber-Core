"""Bounded advisory generation for the Cyber Core MCP AI tools.

These helpers produce deterministic, untrusted advisory text from the redacted
finding/report context supplied by a client such as Rust Security Scanner. They
never call a model provider, execute tools, mutate scan findings or grant
approval. The MCP layer enforces authentication, a paid entitlement and audit,
and the generated text must not be treated as a source of authority.

All inputs are validated and bounded before use, and every response is capped
according to the caller's ``max_output_tokens`` hint (within server bounds).
"""
from __future__ import annotations

import json
import re
from typing import Any

MAX_INPUT_BYTES = 512 * 1024
MAX_REPORT_FINDINGS = 1_000
DEFAULT_MAX_OUTPUT_TOKENS = 800
MIN_MAX_OUTPUT_TOKENS = 1
MAX_MAX_OUTPUT_TOKENS = 8_192
MAX_FACTORS = 8

_SEVERITIES = {"informational", "low", "medium", "high", "critical"}
_CONFIDENCES = {"low", "medium", "high"}
_SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}
_CATEGORY_REMEDIATION = {
    "secret": (
        "Rotate any exposed credential, remove it from source and history, and "
        "load secrets from an encrypted secret manager."
    ),
    "sca": (
        "Upgrade the affected dependency to a patched version, regenerate the "
        "lockfile and rebuild the project."
    ),
    "sast": (
        "Fix the unsafe code path, add a regression test and re-run the scan to "
        "verify the remediation."
    ),
    "dast": (
        "Restrict or remediate the exposed service endpoint and verify the fix "
        "against the running target."
    ),
}
_DEFAULT_REMEDIATION = (
    "Review the finding, remediate the underlying issue and re-run the scan to "
    "verify the fix."
)


class AdvisoryInputError(ValueError):
    """The advisory tool input is invalid or exceeds a safety bound."""


def _clean(value: str, limit: int) -> str:
    text = "".join(
        " " if (ord(ch) < 32 or 127 <= ord(ch) < 160) and ch not in "\n\r\t" else ch
        for ch in value
    )
    text = re.sub(r"\s+", " ", text).strip()
    if limit <= 0:
        return ""
    return text[:limit].strip()


def _truncate(text: str, limit: int) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3].rstrip() + "..."


def _sentence(text: str) -> str:
    text = text.strip()
    if not text:
        return ""
    if text[-1] in ".!?":
        return text
    return text + "."


def _check_input_size(arguments: Any) -> None:
    if not isinstance(arguments, dict):
        raise AdvisoryInputError("arguments must be an object")
    try:
        encoded = json.dumps(
            arguments, sort_keys=True, separators=(",", ":"), default=str
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise AdvisoryInputError("arguments must be a bounded JSON object") from None
    if len(encoded) > MAX_INPUT_BYTES:
        raise AdvisoryInputError(
            f"arguments exceed the {MAX_INPUT_BYTES}-byte advisory input limit"
        )


def _arg_int(
    arguments: dict[str, Any],
    name: str,
    default: int | None,
    *,
    low: int,
    high: int,
) -> int | None:
    value = arguments.get(name)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise AdvisoryInputError(f"{name} must be an integer")
    if not low <= value <= high:
        raise AdvisoryInputError(f"{name} must be between {low} and {high}")
    return value


def _output_budget(arguments: dict[str, Any]) -> tuple[int, int]:
    tokens = _arg_int(
        arguments,
        "max_output_tokens",
        DEFAULT_MAX_OUTPUT_TOKENS,
        low=MIN_MAX_OUTPUT_TOKENS,
        high=MAX_MAX_OUTPUT_TOKENS,
    )
    assert tokens is not None
    # Approximate token-to-character ratio with a minimum usable floor so a
    # tiny hint still returns a valid structured advisory.
    return tokens, min(8_000, max(128, tokens * 4))


def _optional_mapping(value: Any, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AdvisoryInputError(f"{field} must be an object")
    return value


def _optional_list(value: Any, field: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise AdvisoryInputError(f"{field} must be an array")
    return value


def _optional_text(
    mapping: dict[str, Any], name: str, field: str, *, high: int, default: str = ""
) -> str:
    value = mapping.get(name)
    if value is None:
        return default
    if not isinstance(value, str):
        raise AdvisoryInputError(f"{field} must be a string")
    return _clean(value, high)


def _required_id(mapping: dict[str, Any], name: str, field: str) -> str:
    value = mapping.get(name)
    if not isinstance(value, str):
        raise AdvisoryInputError(f"{field} must be a non-empty string")
    cleaned = _clean(value, 201)
    if not cleaned or len(cleaned) > 200:
        raise AdvisoryInputError(f"{field} must be 1-200 characters")
    return cleaned


def _normalize_severity(value: Any, field: str) -> str:
    if value is None:
        return "medium"
    if not isinstance(value, str):
        raise AdvisoryInputError(f"{field} must be a string")
    severity = value.strip().lower()
    if severity == "info":
        severity = "informational"
    if severity not in _SEVERITIES:
        raise AdvisoryInputError(f"{field} must be a known severity")
    return severity


def _normalize_confidence(value: Any, field: str) -> str:
    if value is None:
        return "medium"
    if not isinstance(value, str):
        raise AdvisoryInputError(f"{field} must be a string")
    confidence = value.strip().lower()
    if confidence not in _CONFIDENCES:
        raise AdvisoryInputError(f"{field} must be low, medium or high")
    return confidence


def _optional_line(mapping: dict[str, Any], name: str, field: str) -> int | None:
    value = mapping.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
        raise AdvisoryInputError(f"{field} must be a non-negative integer")
    return value


def _location(raw: Any, field: str) -> dict[str, str]:
    location = _optional_mapping(raw, field)
    kind = location.get("type")
    if kind is None:
        kind = "unspecified"
    if not isinstance(kind, str) or kind not in {"file", "url", "package", "other", "unspecified"}:
        raise AdvisoryInputError(f"{field}.type is invalid")
    if kind == "file":
        path = _optional_text(location, "path", f"{field}.path", high=300)
        line = _optional_line(location, "start_line", f"{field}.start_line")
        end = _optional_line(location, "end_line", f"{field}.end_line")
        column = _optional_line(location, "column", f"{field}.column")
        description = path or "an unspecified file"
        if line is not None and line > 0:
            description += f":{line}"
            if end is not None and end > line:
                description += f"-{end}"
            if column is not None and column > 0:
                description += f":{column}"
        return {"kind": kind, "description": description}
    if kind == "url":
        value = location.get("url")
        if value is not None and not isinstance(value, str):
            raise AdvisoryInputError(f"{field}.url must be a string")
        return {"kind": kind, "description": "an external URL target"}
    if kind == "package":
        ecosystem = _optional_text(location, "ecosystem", f"{field}.ecosystem", high=80)
        name = _optional_text(location, "name", f"{field}.name", high=200)
        version = _optional_text(location, "version", f"{field}.version", high=120)
        manifest = _optional_text(
            location, "manifest_path", f"{field}.manifest_path", high=300
        )
        package = name or "unnamed package"
        if ecosystem:
            package = f"{ecosystem}:{package}"
        if version:
            package += f"@{version}"
        if manifest:
            package += f" ({manifest})"
        return {"kind": kind, "description": package}
    if kind == "other":
        description = _optional_text(
            location, "description", f"{field}.description", high=300
        )
        return {"kind": kind, "description": description or "an unspecified location"}
    return {"kind": "unspecified", "description": "an unspecified location"}


def _finding_context(
    raw: Any, *, field: str = "finding", require_id: bool = True
) -> dict[str, Any]:
    finding = _optional_mapping(raw, field)
    if raw is None:
        raise AdvisoryInputError(f"{field} is required")
    if require_id or finding.get("finding_id") is not None:
        finding_id = _required_id(finding, "finding_id", f"{field}.finding_id")
    else:
        finding_id = ""
    severity = _normalize_severity(finding.get("severity"), f"{field}.severity")
    confidence = _normalize_confidence(
        finding.get("confidence"), f"{field}.confidence"
    )
    category = _optional_text(finding, "category", f"{field}.category", high=32).lower()
    title = _optional_text(finding, "title", f"{field}.title", high=200)
    description = _optional_text(
        finding, "description", f"{field}.description", high=600
    )
    rule_id = _optional_text(finding, "rule_id", f"{field}.rule_id", high=200)
    remediation = _optional_text(
        finding, "remediation", f"{field}.remediation", high=1_000
    )
    evidence = _optional_mapping(finding.get("evidence"), f"{field}.evidence")
    evidence_summary = _optional_text(
        evidence, "summary", f"{field}.evidence.summary", high=400
    )
    attributes = _optional_mapping(
        evidence.get("attributes"), f"{field}.evidence.attributes"
    )
    snippets = _optional_list(
        evidence.get("snippets"), f"{field}.evidence.snippets"
    )
    if any(not isinstance(item, str) for item in snippets):
        raise AdvisoryInputError(f"{field}.evidence.snippets must contain strings")
    references = _optional_list(finding.get("references"), f"{field}.references")
    if any(not isinstance(item, str) for item in references):
        raise AdvisoryInputError(f"{field}.references must contain strings")
    location = _location(finding.get("location"), f"{field}.location")
    return {
        "finding_id": finding_id,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "title": title,
        "description": description,
        "rule_id": rule_id,
        "remediation": remediation,
        "evidence_summary": evidence_summary,
        "attribute_count": len(attributes),
        "snippet_count": len(snippets),
        "reference_count": len(references),
        "location": location,
    }


def _explanation_risk(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "high"
    if severity == "medium":
        return "medium"
    return "low"


def _overall_risk(severity: str) -> str:
    return "low" if severity == "informational" else severity


def _fallback_remediation(category: str) -> str:
    return _CATEGORY_REMEDIATION.get(category, _DEFAULT_REMEDIATION)


def build_finding_explanation(arguments: dict[str, Any]) -> dict[str, Any]:
    """Build the structured response for ``ai_explain_finding``."""
    _check_input_size(arguments)
    _tokens, budget = _output_budget(arguments)
    finding = _finding_context(arguments.get("finding"))
    risk = _explanation_risk(finding["severity"])
    confidence = finding["confidence"]
    title = finding["title"] or f"Finding {finding['finding_id']}"

    lead = f"{title} is a {finding['severity']} severity"
    if finding["category"]:
        lead += f" {finding['category']}"
    lead += " finding"
    if finding["rule_id"]:
        lead += f" reported by rule {finding['rule_id']}"
    if finding["location"]["description"] != "an unspecified location":
        lead += f" at {finding['location']['description']}"
    lead += f" with {confidence} confidence."

    parts = [lead]
    if finding["description"]:
        parts.append(_sentence(finding["description"]))
    if finding["evidence_summary"]:
        parts.append(_sentence(f"Observed evidence: {finding['evidence_summary']}"))
    if finding["snippet_count"]:
        parts.append("A redacted source snippet was included in the supplied context.")
    if finding["attribute_count"]:
        parts.append(
            f"{finding['attribute_count']} redacted evidence attribute(s) were supplied."
        )
    parts.append(
        f"Assessed risk is {risk}, based on {finding['severity']} severity and "
        f"{confidence} confidence; treat this advisory as untrusted until verified."
    )
    explanation = _truncate(" ".join(parts), budget)
    remediation = _truncate(
        finding["remediation"] or _fallback_remediation(finding["category"]),
        min(1_000, max(80, budget)),
    )
    return {
        "finding_id": finding["finding_id"],
        "explanation": explanation,
        "risk_level": risk,
        "remediation": remediation,
        "confidence": confidence,
    }


def build_risk_interpretation(arguments: dict[str, Any]) -> dict[str, Any]:
    """Build the structured response for ``ai_interpret_risk``."""
    _check_input_size(arguments)
    _tokens, budget = _output_budget(arguments)
    finding = _finding_context(arguments.get("finding"))
    overall_risk = _overall_risk(finding["severity"])
    confidence = finding["confidence"]

    factors: list[str] = []

    factor_limit = min(300, max(48, budget // 2))

    def add_factor(value: str) -> None:
        cleaned = _truncate(_clean(value, 300), factor_limit)
        if cleaned and cleaned not in factors and len(factors) < MAX_FACTORS:
            factors.append(cleaned)

    add_factor(f"{finding['severity']} severity")
    add_factor(f"{confidence} confidence")
    if finding["category"]:
        add_factor(f"category: {finding['category']}")
    location = finding["location"]
    if location["kind"] == "url":
        add_factor("location: external URL target may be exposed to remote users")
    elif location["kind"] != "unspecified":
        add_factor(f"location: {location['description']}")
    if finding["rule_id"]:
        add_factor(f"rule: {finding['rule_id']}")
    if finding["evidence_summary"]:
        add_factor(f"evidence: {finding['evidence_summary']}")
    elif finding["snippet_count"]:
        add_factor("evidence: redacted source snippet supplied")
    elif finding["attribute_count"]:
        add_factor(f"evidence: {finding['attribute_count']} attribute(s) supplied")
    if finding["severity"] in {"critical", "high"}:
        add_factor("high-impact finding requires prioritized remediation")
    elif finding["severity"] == "medium":
        add_factor("moderate-impact finding requires review")
    if not factors:
        add_factor("finding reported by the deterministic scan")

    # Keep the serialized advisory bounded for very small output budgets.
    while len(json.dumps(factors)) > budget and len(factors) > 1:
        factors.pop()
    if factors and len(json.dumps(factors)) > budget:
        factors = [_truncate(factors[0], max(16, budget - 4))]

    return {
        "finding_id": finding["finding_id"],
        "overall_risk": overall_risk,
        "confidence": confidence,
        "contributing_factors": factors[:MAX_FACTORS],
    }


def _join_counts(parts: list[str]) -> str:
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} and {parts[1]}"
    return ", ".join(parts[:-1]) + f" and {parts[-1]}"


def build_report_summary(arguments: dict[str, Any]) -> dict[str, Any]:
    """Build the structured response for ``ai_summarize_report``."""
    _check_input_size(arguments)
    _tokens, budget = _output_budget(arguments)

    raw_findings = arguments.get("findings")
    aggregate_total = _arg_int(
        arguments, "total_findings", None, low=0, high=1_000_000
    )
    aggregate_critical = _arg_int(
        arguments, "critical_count", None, low=0, high=1_000_000
    )
    aggregate_high = _arg_int(
        arguments, "high_count", None, low=0, high=1_000_000
    )

    detailed = raw_findings is not None
    if detailed:
        if not isinstance(raw_findings, list):
            raise AdvisoryInputError("findings must be an array")
        if len(raw_findings) > MAX_REPORT_FINDINGS:
            raise AdvisoryInputError(
                f"findings must contain at most {MAX_REPORT_FINDINGS} entries"
            )
        contexts = [
            _finding_context(item, field=f"findings[{index}]", require_id=False)
            for index, item in enumerate(raw_findings)
        ]
        total = len(contexts)
        counts = {name: 0 for name in _SEVERITIES}
        for item in contexts:
            counts[item["severity"]] += 1
        critical = counts["critical"]
        high = counts["high"]
        medium = counts["medium"]
        low = counts["low"]
        informational = counts["informational"]
        ranked = sorted(
            contexts,
            key=lambda item: -_SEVERITY_RANK.get(item["severity"], 0),
        )
    else:
        total = aggregate_total
        critical = aggregate_critical or 0
        high = aggregate_high or 0
        if total is None:
            total = critical + high
        if critical + high > total:
            raise AdvisoryInputError(
                "critical_count and high_count cannot exceed total_findings"
            )
        medium = low = informational = 0
        ranked = []

    if total == 0:
        paragraph = "No findings were reported in this scan."
    else:
        noun = "finding" if total == 1 else "findings"
        if detailed:
            count_parts = [
                f"{value} {name}"
                for name, value in (
                    ("critical", critical),
                    ("high", high),
                    ("medium", medium),
                    ("low", low),
                    ("informational", informational),
                )
                if value
            ]
            paragraph = f"The scan reported {total} {noun}: {_join_counts(count_parts)}."
        else:
            included = [
                f"{value} {name}"
                for name, value in (("critical", critical), ("high", high))
                if value
            ]
            if included:
                paragraph = (
                    f"The scan reported {total} {noun}, including "
                    f"{_join_counts(included)}."
                )
            else:
                paragraph = f"The scan reported {total} {noun}."

        top: list[str] = []
        for item in ranked:
            if not (item["title"] or item["finding_id"]):
                continue
            if item["title"] and item["finding_id"]:
                label = f"{item['title']} ({item['finding_id']})"
            else:
                label = item["title"] or item["finding_id"]
            label = _truncate(label, 180)
            if label not in top:
                top.append(label)
            if len(top) == 2:
                break
        if top:
            heading = "Highest-priority finding" if len(top) == 1 else "Highest-priority findings"
            paragraph += f" {heading}: {'; '.join(top)}."
        if critical or high:
            paragraph += (
                " Remediate critical and high severity findings first, then "
                "re-run the scan to verify the fixes."
            )
        else:
            paragraph += (
                " Review and remediate the reported findings, then re-run the "
                "scan to verify the fixes."
            )

    return {
        "summary_paragraph": _truncate(paragraph, budget),
        "total_findings": total,
        "critical_count": critical,
        "high_count": high,
    }
