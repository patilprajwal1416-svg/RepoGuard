import unittest

from backend.finding_engine import process_findings


class FindingEngineTests(unittest.TestCase):

    def test_high_severity_priority(self):

        findings = [{
            "id": "RG001",
            "file": "app.py",
            "line": 1,
            "issue": "Hardcoded Credentials",
            "severity": "HIGH",
            "fix": "Use environment variables."
        }]

        processed, summary = process_findings(findings)

        self.assertEqual(processed[0]["priority"], "P2")

    def test_duplicate_removal(self):

        finding = {
            "id": "RG001",
            "file": "app.py",
            "line": 1,
            "issue": "Hardcoded Credentials",
            "severity": "HIGH",
            "fix": "Use environment variables."
        }

        processed, summary = process_findings([
            finding,
            finding
        ])

        self.assertEqual(len(processed), 1)
        self.assertEqual(summary["duplicates_removed"], 1)

    def test_critical_priority(self):

        findings = [{
            "id": "RG010",
            "file": "app.py",
            "line": 5,
            "issue": "Critical Test",
            "severity": "CRITICAL"
        }]

        processed, summary = process_findings(findings)

        self.assertEqual(processed[0]["priority"], "P1")

    def test_review_status(self):

        findings = [{
            "id": "RG001",
            "file": "app.py",
            "line": 1,
            "issue": "Test Finding",
            "severity": "HIGH"
        }]

        processed, summary = process_findings(findings)

        self.assertEqual(
            processed[0]["review_status"],
            "Needs Human Review"
        )


if __name__ == "__main__":
    unittest.main()