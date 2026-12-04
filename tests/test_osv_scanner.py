import unittest
from unittest.mock import patch

from backend.osv_scanner import scan_dependencies


class OSVScannerTests(unittest.TestCase):

    def setUp(self):

        self.dependency = {
            "package": "requests",
            "version": "2.32.0",
            "ecosystem": "PyPI",
            "file": "requirements.txt",
            "line": 1
        }

    @patch(
        "backend.osv_scanner.query_osv",
        return_value=[]
    )
    def test_no_vulnerability(self, mock_query):

        findings, errors = scan_dependencies([
            self.dependency
        ])

        self.assertEqual(len(findings), 0)
        self.assertEqual(len(errors), 0)

    @patch("backend.osv_scanner.query_osv")
    def test_vulnerability_detected(self, mock_query):

        mock_query.return_value = [{
            "id": "TEST-2026-001",
            "summary": "Test security vulnerability",
            "affected": [{
                "ecosystem_specific": {
                    "severity": "HIGH"
                }
            }],
            "references": [{
                "url": "https://example.com/security"
            }]
        }]

        findings, errors = scan_dependencies([
            self.dependency
        ])

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["package"], "requests")
        self.assertEqual(len(errors), 0)

    @patch(
        "backend.osv_scanner.query_osv",
        side_effect=RuntimeError("Connection failed")
    )
    def test_api_error(self, mock_query):

        findings, errors = scan_dependencies([
            self.dependency
        ])

        self.assertEqual(len(findings), 0)
        self.assertEqual(len(errors), 1)

    @patch(
        "backend.osv_scanner.query_osv",
        return_value=[{"id": "TEST-001"}]
    )
    def test_unknown_severity(self, mock_query):

        findings, errors = scan_dependencies([
            self.dependency
        ])

        self.assertEqual(findings[0]["severity"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()