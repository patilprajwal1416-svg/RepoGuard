import hashlib
from collections import Counter


PRIORITY_MAP = {
    "CRITICAL": "P1",
    "HIGH": "P2",
    "MEDIUM": "P3",
    "LOW": "P4"
}

SEVERITY_LEVELS = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
]


def generate_fingerprint(finding):

    raw_data = (
        f"{finding.get('id', '')}|"
        f"{finding.get('file', '')}|"
        f"{finding.get('line', '')}|"
        f"{finding.get('issue', '')}"
    )

    return hashlib.sha256(
        raw_data.encode("utf-8")
    ).hexdigest()[:16]


def process_findings(findings):

    unique_findings = []
    seen = set()

    for original in findings:

        finding = dict(original)

        fingerprint = generate_fingerprint(finding)

        if fingerprint in seen:
            continue

        seen.add(fingerprint)

        severity = str(
            finding.get("severity", "LOW")
        ).upper()

        priority = PRIORITY_MAP.get(severity, "P4")

        finding["fingerprint"] = fingerprint
        finding["priority"] = priority

        finding["review_status"] = "Needs Human Review"

        finding["assessment_basis"] = (
            "Static pattern match. "
            "Exploitability has not been verified."
        )

        finding["review_guidance"] = (
            "Review surrounding code and application context "
            "before confirming this vulnerability."
        )

        unique_findings.append(finding)

    severity_counts = Counter(
        item["severity"].upper()
        for item in unique_findings
    )

    priority_counts = Counter(
        item["priority"]
        for item in unique_findings
    )

    summary = {

        "total_findings": len(findings),

        "unique_findings": len(unique_findings),

        "duplicates_removed": (
            len(findings) - len(unique_findings)
        ),

        "needs_review": len(unique_findings),

        "by_severity": {
            level: severity_counts.get(level, 0)
            for level in SEVERITY_LEVELS
        },

        "by_priority": {
            priority: priority_counts.get(priority, 0)
            for priority in ["P1", "P2", "P3", "P4"]
        }
    }

    return unique_findings, summary