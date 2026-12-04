import json
import re
from pathlib import PurePosixPath


# ==========================================
# DEPENDENCY PATTERNS
# ==========================================

REQUIREMENT_PATTERN = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*"
    r"(?P<version>[^\s;#]+)"
)

MAX_DEPENDENCIES = 100


# ==========================================
# PYTHON REQUIREMENTS SCANNER
# ==========================================

def parse_requirements(content, filename):

    dependencies = []

    for line_number, line in enumerate(
        content.splitlines(), start=1
    ):

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        match = REQUIREMENT_PATTERN.match(line)

        if not match:
            continue

        name = match.group("name")
        version = match.group("version")

        # Ignore wildcard versions
        if "*" in version:
            continue

        dependencies.append({

            "package": name,
            "version": version,
            "ecosystem": "PyPI",
            "file": filename,
            "line": line_number

        })

    return dependencies


# ==========================================
# JAVASCRIPT PACKAGE-LOCK SCANNER
# ==========================================

def parse_package_lock(content, filename):

    dependencies = []

    try:
        data = json.loads(content)

    except (json.JSONDecodeError, TypeError):
        return dependencies

    packages = data.get("packages", {})

    # package-lock v2 / v3
    if isinstance(packages, dict) and packages:

        for path, details in packages.items():

            if not path.startswith("node_modules/"):
                continue

            if not isinstance(details, dict):
                continue

            if details.get("link"):
                continue

            package_name = (
                details.get("name")
                or path.rsplit("node_modules/", 1)[-1]
            )

            version = details.get("version")

            if not version:
                continue

            dependencies.append({

                "package": package_name,
                "version": str(version),
                "ecosystem": "npm",
                "file": filename,
                "line": None

            })

    # package-lock v1
    else:

        def walk_dependencies(items):

            for name, details in items.items():

                if not isinstance(details, dict):
                    continue

                version = details.get("version")

                if version:

                    dependencies.append({

                        "package": details.get("name", name),
                        "version": str(version),
                        "ecosystem": "npm",
                        "file": filename,
                        "line": None

                    })

                nested = details.get("dependencies", {})

                if isinstance(nested, dict):
                    walk_dependencies(nested)

        walk_dependencies(data.get("dependencies", {}))

    return dependencies


# ==========================================
# MAIN DEPENDENCY DETECTOR
# ==========================================

def parse_dependency_manifests(manifest_files):

    all_dependencies = []

    for filename, content in manifest_files.items():

        manifest_name = PurePosixPath(
            filename.replace("\\", "/")
        ).name.lower()

        # Python requirements files
        if (
            manifest_name.startswith("requirements")
            and manifest_name.endswith(".txt")
        ):

            dependencies = parse_requirements(
                content,
                filename
            )

        # JavaScript package lock
        elif manifest_name == "package-lock.json":

            dependencies = parse_package_lock(
                content,
                filename
            )

        else:
            continue

        all_dependencies.extend(dependencies)

    # Remove duplicate package/version entries
    unique_dependencies = []
    seen = set()

    for dependency in all_dependencies:

        key = (
            dependency["ecosystem"],
            dependency["package"].lower(),
            dependency["version"]
        )

        if key in seen:
            continue

        seen.add(key)
        unique_dependencies.append(dependency)

    return unique_dependencies[:MAX_DEPENDENCIES]