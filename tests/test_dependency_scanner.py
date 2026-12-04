import unittest
import json

from backend.dependency_scanner import (
    parse_dependency_manifests
)


class DependencyScannerTests(unittest.TestCase):

    def test_requirements_scanning(self):

        manifests = {
            "requirements.txt": (
                "requests==2.32.0\n"
                "flask>=2.0\n"
                "urllib3==2.2.1\n"
            )
        }

        dependencies = parse_dependency_manifests(manifests)

        self.assertEqual(len(dependencies), 2)

        self.assertEqual(
            dependencies[0]["package"],
            "requests"
        )

        self.assertEqual(
            dependencies[0]["ecosystem"],
            "PyPI"
        )

    def test_package_lock_scanning(self):

        package_lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "demo"
                },
                "node_modules/lodash": {
                    "version": "4.17.20"
                }
            }
        }

        manifests = {
            "package-lock.json": json.dumps(package_lock)
        }

        dependencies = parse_dependency_manifests(manifests)

        self.assertEqual(len(dependencies), 1)

        self.assertEqual(
            dependencies[0]["package"],
            "lodash"
        )

        self.assertEqual(
            dependencies[0]["version"],
            "4.17.20"
        )

    def test_invalid_json(self):

        manifests = {
            "package-lock.json": "{invalid json"
        }

        dependencies = parse_dependency_manifests(manifests)

        self.assertEqual(len(dependencies), 0)

    def test_duplicate_dependencies(self):

        manifests = {
            "requirements.txt": (
                "requests==2.32.0\n"
            ),
            "requirements-dev.txt": (
                "requests==2.32.0\n"
            )
        }

        dependencies = parse_dependency_manifests(manifests)

        self.assertEqual(len(dependencies), 1)


if __name__ == "__main__":
    unittest.main()