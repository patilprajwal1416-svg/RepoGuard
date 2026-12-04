import unittest

from backend.github_scanner import validate_github_url


class GitHubScannerTests(unittest.TestCase):

    def test_valid_repository_url(self):
        result = validate_github_url(
            "https://github.com/owner/repository"
        )
        self.assertEqual(result, ("owner", "repository"))

    def test_git_extension(self):
        result = validate_github_url(
            "https://github.com/owner/repository.git"
        )
        self.assertEqual(result, ("owner", "repository"))

    def test_http_rejected(self):
        with self.assertRaises(ValueError):
            validate_github_url(
                "http://github.com/owner/repository"
            )

    def test_invalid_domain(self):
        with self.assertRaises(ValueError):
            validate_github_url(
                "https://example.com/owner/repository"
            )

    def test_invalid_repository_path(self):
        with self.assertRaises(ValueError):
            validate_github_url(
                "https://github.com/owner/repository/issues"
            )

    def test_query_parameters_rejected(self):
        with self.assertRaises(ValueError):
            validate_github_url(
                "https://github.com/owner/repository?tab=readme"
            )

    def test_credentials_rejected(self):
        with self.assertRaises(ValueError):
            validate_github_url(
                "https://user@github.com/owner/repository"
            )


if __name__ == "__main__":
    unittest.main()