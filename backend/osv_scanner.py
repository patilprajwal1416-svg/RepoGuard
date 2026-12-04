import json

from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


OSV_QUERY_URL = "https://api.osv.dev/v1/query"

VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
}


# ==========================================
# EXTRACT SEVERITY
# ==========================================

def get_severity(vulnerability):

    for affected in vulnerability.get("affected", []):

        for key in (
            "database_specific",
            "ecosystem_specific"
        ):

            details = affected.get(key, {})

            severity = str(
                details.get("severity", "")
            ).upper()

            if severity in VALID_SEVERITIES:
                return severity

    return "UNKNOWN"


# ==========================================
# QUERY OSV DATABASE
# ==========================================

def query_osv(dependency, timeout=12):

    package = dependency.get("package")
    version = dependency.get("version")
    ecosystem = dependency.get("ecosystem")

    if not package or not version or not ecosystem:
        raise ValueError("Invalid dependency information.")

    payload = {

        "package": {
            "name": package,
            "ecosystem": ecosystem
        },

        "version": version
    }

    request = Request(

        OSV_QUERY_URL,

        data=json.dumps(payload).encode("utf-8"),

        headers={
            "Content-Type": "application/json",
            "User-Agent": "RepoGuard-Security-Scanner"
        },

        method="POST"

    )

    try:

        with urlopen(request, timeout=timeout) as response:

            data = json.loads(
                response.read().decode("utf-8")
            )

    except HTTPError as error:

        raise RuntimeError(
            f"OSV API returned HTTP {error.code}."
        ) from error

    except (URLError, TimeoutError, OSError) as error:

        raise RuntimeError(
            "Unable to connect to OSV database."
        ) from error

    except (json.JSONDecodeError, UnicodeDecodeError):

        raise ValueError(
            "Invalid response received from OSV."
        )

    if not isinstance(data, dict):
        raise ValueError("Invalid OSV response format.")

    vulnerabilities = data.get("vulns", [])

    if not isinstance(vulnerabilities, list):
        raise ValueError("Invalid vulnerability data.")

    return vulnerabilities


# ==========================================
# DEPENDENCY VULNERABILITY SCANNER
# ==========================================

def scan_dependencies(dependencies):

    findings = []
    errors = []

    for dependency in dependencies[:100]:

        try:

            vulnerabilities = query_osv(dependency)

        except (RuntimeError, ValueError) as error:

            errors.append({

                "package": dependency.get("package"),

                "version": dependency.get("version"),

                "error": str(error)

            })

            continue

        for vulnerability in vulnerabilities:

            if not isinstance(vulnerability, dict):
                continue

            references = [

                item.get("url")

                for item in vulnerability.get("references", [])

                if isinstance(item, dict) and item.get("url")

            ]

            findings.append({

                "id": vulnerability.get(
                    "id", "UNKNOWN"
                ),

                "package": dependency["package"],

                "version": dependency["version"],

                "ecosystem": dependency["ecosystem"],

                "file": dependency.get("file"),

                "line": dependency.get("line"),

                "severity": get_severity(vulnerability),

                "summary": vulnerability.get(
                    "summary",
                    "Known vulnerability reported by OSV."
                ),

                "references": references,

                "source": "OSV"

            })

    return findings, errors