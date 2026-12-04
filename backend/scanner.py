import re
import argparse
from pathlib import Path

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts",
    ".java", ".c", ".cpp", ".php"
}

SKIP_DIRECTORIES = {
    ".git", ".venv", "venv",
    "node_modules", "__pycache__"
}

RULES = [
    {
        "id": "RG001",
        "name": "Hardcoded Credentials",
        "pattern": re.compile(
            r"""(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*['"][^'"]{6,}['"]"""
        ),
        "severity": "HIGH",
        "fix": "Move credentials to environment variables."
    },
    {
        "id": "RG002",
        "name": "Unsafe Dynamic Execution",
        "pattern": re.compile(r"\b(eval|exec)\s*\("),
        "severity": "HIGH",
        "fix": "Avoid dynamic execution of untrusted input."
    },
    {
        "id": "RG003",
        "name": "Disabled TLS Verification",
        "pattern": re.compile(r"\bverify\s*=\s*False\b"),
        "severity": "HIGH",
        "fix": "Enable TLS certificate verification."
    },
    {
        "id": "RG004",
        "name": "Unsafe Subprocess Configuration",
        "pattern": re.compile(
            r"subprocess\.(run|Popen|call)\s*\(.*shell\s*=\s*True"
        ),
        "severity": "HIGH",
        "fix": "Avoid shell execution with untrusted input."
    },
    {
        "id": "RG005",
        "name": "Unsafe C String Function",
        "pattern": re.compile(
            r"\b(gets|strcpy|sprintf)\s*\("
        ),
        "severity": "MEDIUM",
        "fix": "Use safer alternatives and validate buffer boundaries."
    }
]


# ==========================================
# TEST FILE IDENTIFICATION
# ==========================================

def is_test_file(filename):

    normalized_parts = filename.replace("\\", "/").lower().split("/")

    file_name = normalized_parts[-1]

    test_directories = {
        "test",
        "tests",
        "testing",
        "spec",
        "specs"
    }

    if any(part in test_directories for part in normalized_parts):
        return True

    if file_name.startswith(("test_", "test-")):
        return True

    if ".test." in file_name or ".spec." in file_name:
        return True

    if Path(file_name).stem.endswith("_test"):
        return True

    return False


# ==========================================
# SOURCE CODE SCANNER
# ==========================================

def scan_source_files(source_files):

    findings = []
    scanned_files = 0

    for filename, content in source_files.items():

        extension = Path(filename).suffix.lower()

        if extension not in SUPPORTED_EXTENSIONS:
            continue

        scanned_files += 1

        # Identify test files
        test_file = is_test_file(filename)

        # Scan source code
        for line_number, line in enumerate(
            content.splitlines(), start=1
        ):

            for rule in RULES:

                if rule["pattern"].search(line):

                    findings.append({

                        "id": rule["id"],

                        "file": filename,

                        "line": line_number,

                        "issue": rule["name"],

                        "severity": rule["severity"],

                        "fix": rule["fix"],

                        "context": (
                            "Test file - manual review required."
                            if test_file
                            else "Application source - manual review required."
                        )

                    })

    return scanned_files, findings


# ==========================================
# PROJECT SCANNER
# ==========================================

def scan_project(project_path):

    root = Path(project_path)

    if not root.exists() or not root.is_dir():

        raise ValueError(
            "Please provide a valid project directory."
        )

    source_files = {}

    for file in root.rglob("*"):

        if not file.is_file():
            continue

        relative_path = file.relative_to(root)

        if any(
            part in SKIP_DIRECTORIES
            for part in relative_path.parts
        ):
            continue

        if file.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue

        try:

            if file.stat().st_size > 1_000_000:
                continue

            content = file.read_text(
                encoding="utf-8",
                errors="replace"
            )

            source_files[
                str(relative_path).replace("\\", "/")
            ] = content

        except OSError:
            continue

    return scan_source_files(source_files)


# ==========================================
# COMMAND LINE INTERFACE
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="RepoGuard Security Scanner"
    )

    parser.add_argument(
        "project",
        help="Path of the project to scan"
    )

    args = parser.parse_args()

    try:

        scanned, findings = scan_project(args.project)

    except (ValueError, OSError) as error:

        print(f"Error: {error}")
        return

    print("\n========== REPOGUARD ==========")

    print(f"Files Scanned: {scanned}")

    print(f"Issues Found: {len(findings)}")

    for finding in findings:

        print("\n------------------------------")

        print(
            f"[{finding['severity']}] {finding['issue']}"
        )

        print(f"File: {finding['file']}")

        print(f"Line: {finding['line']}")

        print(f"Context: {finding['context']}")

        print(f"Fix: {finding['fix']}")

    print("\n========== SCAN COMPLETE ==========")


if __name__ == "__main__":
    main()