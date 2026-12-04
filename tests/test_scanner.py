import unittest

from backend.scanner import scan_source_files


class RepoGuardTests(unittest.TestCase):

    def test_hardcoded_credentials(self):

        source = {
            "app.py": 'password = "admin12345"'
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(scanned, 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["id"], "RG001")

    def test_unsafe_dynamic_execution(self):

        source = {
            "app.py": "result = eval(user_input)"
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(scanned, 1)
        self.assertEqual(findings[0]["id"], "RG002")

    def test_correct_line_number(self):

        source = {
            "app.py": (
                "# Example\n"
                "safe = True\n"
                'password = "admin12345"\n'
            )
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(findings[0]["line"], 3)

    def test_safe_code(self):

        source = {
            "app.py": "name = 'Prajwal'\nprint(name)"
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(scanned, 1)
        self.assertEqual(len(findings), 0)

    def test_unsupported_file(self):

        source = {
            "app.txt": "password = 'admin12345'"
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(scanned, 0)
        self.assertEqual(len(findings), 0)

    # ==================================
    # TEST FILE CONTEXT
    # ==================================

    def test_test_file_context(self):

        source = {
            "tests/test_app.py": 'password = "admin12345"'
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(scanned, 1)
        self.assertEqual(len(findings), 1)

        self.assertEqual(
            findings[0]["context"],
            "Test file - manual review required."
        )

    # ==================================
    # APPLICATION FILE CONTEXT
    # ==================================

    def test_application_file_context(self):

        source = {
            "app.py": 'password = "admin12345"'
        }

        scanned, findings = scan_source_files(source)

        self.assertEqual(scanned, 1)
        self.assertEqual(len(findings), 1)

        self.assertEqual(
            findings[0]["context"],
            "Application source - manual review required."
        )


if __name__ == "__main__":
    unittest.main()