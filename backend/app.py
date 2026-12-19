from flask import Flask, render_template, request
from pathlib import Path
from tempfile import TemporaryDirectory

from werkzeug.utils import secure_filename

from .scanner import scan_project, scan_source_files
from .github_scanner import fetch_github_repository
from .finding_engine import process_findings
from .dependency_scanner import parse_dependency_manifests
from .osv_scanner import scan_dependencies
from .website_scanner import scan_website


# ==================================
# FLASK CONFIGURATION
# ==================================

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".py", ".js", ".ts",
    ".java", ".c", ".cpp", ".php"
}


# ==================================
# MAIN ROUTE
# ==================================

@app.route("/", methods=["GET", "POST"])
def index():

    results = None
    error = None
    filename = None

    github_results = None
    github_error = None

    website_results = None
    website_error = None

    if request.method == "POST":

        scan_type = request.form.get("scan_type", "file")


        # ==================================
        # 1. GITHUB REPOSITORY SCANNER
        # ==================================

        if scan_type == "github":

            repo_url = request.form.get(
                "github_url", ""
            ).strip()

            if not repo_url:

                github_error = "Please enter a GitHub repository URL."

            else:

                try:

                    # Fetch GitHub repository
                    repository = fetch_github_repository(repo_url)

                    # Source code scanning
                    scanned, raw_findings = scan_source_files(
                        repository["files"]
                    )

                    # Process security findings
                    findings, finding_summary = process_findings(
                        raw_findings
                    )

                    # Dependency scanning
                    dependency_files = repository.get(
                        "dependency_files", {}
                    )

                    dependencies = parse_dependency_manifests(
                        dependency_files
                    )

                    # OSV vulnerability database
                    dependency_findings, dependency_errors = (
                        scan_dependencies(dependencies)
                    )

                    # Prepare GitHub report
                    github_results = {

                        "repo": (
                            f"{repository['owner']}/"
                            f"{repository['repo']}"
                        ),

                        "branch": repository["branch"],

                        "scanned": scanned,

                        "findings": findings,

                        "summary": finding_summary,

                        "limited": repository["limited"],

                        "dependency_manifest_count": len(
                            dependency_files
                        ),

                        "dependencies_scanned": len(
                            dependencies
                        ),

                        "dependency_findings": dependency_findings,

                        "dependency_errors": dependency_errors

                    }

                except (ValueError, OSError) as exception:

                    github_error = str(exception)


        # ==================================
        # 2. LOCAL FILE SCANNER
        # ==================================

        elif scan_type == "file":

            uploaded_file = request.files.get("code_file")

            if uploaded_file is None or not uploaded_file.filename:

                error = "Please select a source-code file."

            else:

                filename = secure_filename(
                    uploaded_file.filename
                )

                extension = Path(filename).suffix.lower()

                if not filename or extension not in ALLOWED_EXTENSIONS:

                    error = "Unsupported file type."

                else:

                    try:

                        with TemporaryDirectory() as temp_dir:

                            file_path = Path(temp_dir) / filename

                            uploaded_file.save(file_path)

                            # Scan uploaded source code
                            scanned, raw_findings = scan_project(
                                temp_dir
                            )

                            # Process findings
                            findings, finding_summary = process_findings(
                                raw_findings
                            )

                            # Prepare scan report
                            results = {

                                "scanned": scanned,

                                "findings": findings,

                                "summary": finding_summary

                            }

                    except (OSError, ValueError):

                        error = "Unable to process this file."


        # ==================================
        # 3. WEBSITE SECURITY SCANNER
        # ==================================

        elif scan_type == "website":

            website_url = request.form.get(
                "website_url", ""
            ).strip()

            if not website_url:

                website_error = "Please enter a website URL."

            else:

                try:

                    # Execute website security scan
                    website_results = scan_website(
                        website_url
                    )

                except (ValueError, OSError) as exception:

                    website_error = str(exception)


        # ==================================
        # INVALID SCAN REQUEST
        # ==================================

        else:

            error = "Invalid scan request. Choose file, github, or website."


    # ==================================
    # RENDER FRONTEND
    # ==================================

    return render_template(

        "index.html",

        results=results,

        error=error,

        filename=filename,

        github_results=github_results,

        github_error=github_error,

        website_results=website_results,

        website_error=website_error

    )


# ==================================
# FILE SIZE ERROR HANDLER
# ==================================

@app.errorhandler(413)
def file_too_large(error):

    return render_template(

        "index.html",

        results=None,

        error="File size must be below 1 MB.",

        filename=None,

        github_results=None,

        github_error=None,

        website_results=None,

        website_error=None

    ), 413


# ==================================
# START FLASK APPLICATION
# ==================================

if __name__ == "__main__":

    app.run(

        host="127.0.0.1",

        port=5000,

        debug=False

    )