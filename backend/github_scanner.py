import json
import re

from pathlib import PurePosixPath
from urllib.parse import urlparse, quote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from .scanner import SUPPORTED_EXTENSIONS, SKIP_DIRECTORIES


# ==========================================
# SCANNER LIMITS
# ==========================================

MAX_FILES = 200
MAX_MANIFEST_FILES = 20

MAX_FILE_SIZE = 200_000
MAX_TOTAL_SIZE = 4 * 1024 * 1024
MAX_TREE_SIZE = 7_000_000

TIMEOUT = 15


# ==========================================
# GITHUB URL VALIDATION
# ==========================================

def validate_github_url(repo_url):

    parsed = urlparse(repo_url.strip())

    if parsed.scheme != "https":
        raise ValueError(
            "Please use a secure HTTPS GitHub repository URL."
        )

    if parsed.hostname not in ("github.com", "www.github.com"):
        raise ValueError(
            "Only GitHub repository URLs are supported."
        )

    if parsed.username or parsed.password:
        raise ValueError("Invalid GitHub URL.")

    if parsed.query or parsed.fragment:
        raise ValueError(
            "Enter a simple repository URL without extra parameters."
        )

    parts = parsed.path.strip("/").split("/")

    if len(parts) != 2:
        raise ValueError(
            "Enter URL in this format: "
            "https://github.com/owner/repository"
        )

    owner, repo = parts

    if repo.endswith(".git"):
        repo = repo[:-4]

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner):
        raise ValueError("Invalid GitHub owner name.")

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid repository name.")

    return owner, repo


# ==========================================
# DEPENDENCY MANIFEST IDENTIFICATION
# ==========================================

def is_dependency_manifest(path):

    filename = PurePosixPath(path).name.lower()

    return (
        (
            filename.startswith("requirements")
            and filename.endswith(".txt")
        )
        or filename == "package-lock.json"
    )


# ==========================================
# HTTP REQUEST
# ==========================================

def make_request(url, max_bytes):

    req = Request(
        url,
        headers={
            "User-Agent": "RepoGuard-Security-Scanner",
            "Accept": "application/vnd.github+json"
        }
    )

    try:

        with urlopen(req, timeout=TIMEOUT) as response:

            data = response.read(max_bytes + 1)

            if len(data) > max_bytes:
                raise ValueError(
                    "Repository response is too large."
                )

            return data

    except HTTPError as error:

        if error.code == 403:
            raise ValueError(
                "GitHub API rate limit reached. Please try again later."
            )

        if error.code == 404:
            raise ValueError(
                "Repository not found or repository is private."
            )

        raise ValueError(
            f"GitHub request failed with HTTP {error.code}."
        )

    except (URLError, TimeoutError, OSError):

        raise ValueError(
            "Unable to connect to GitHub. "
            "Check your internet connection."
        )


# ==========================================
# JSON RESPONSE
# ==========================================

def get_json(url):

    data = make_request(url, MAX_TREE_SIZE)

    try:

        return json.loads(data.decode("utf-8"))

    except (UnicodeDecodeError, json.JSONDecodeError):

        raise ValueError(
            "Invalid response received from GitHub."
        )


# ==========================================
# FETCH RAW GITHUB FILE
# ==========================================

def fetch_raw_file(owner, repo, branch, path):

    branch_path = quote(branch, safe="/")
    file_path = quote(path, safe="/")

    url = (
        f"https://raw.githubusercontent.com/"
        f"{owner}/{repo}/{branch_path}/{file_path}"
    )

    data = make_request(url, MAX_FILE_SIZE)

    return data.decode("utf-8", errors="replace")


# ==========================================
# GITHUB REPOSITORY SCANNER
# ==========================================

def fetch_github_repository(repo_url):

    # Validate repository URL
    owner, repo = validate_github_url(repo_url)

    api_url = (
        f"https://api.github.com/repos/"
        f"{quote(owner)}/{quote(repo)}"
    )

    # Fetch repository metadata
    metadata = get_json(api_url)

    if metadata.get("private"):
        raise ValueError(
            "Private repositories are not supported."
        )

    branch = metadata.get("default_branch")

    if not branch:
        raise ValueError(
            "Repository default branch not found."
        )

    # Fetch repository file tree
    tree_url = (
        f"{api_url}/git/trees/{quote(branch, safe='')}"
        "?recursive=1"
    )

    tree_data = get_json(tree_url)

    if "tree" not in tree_data:
        raise ValueError(
            "Unable to read repository structure."
        )

    source_candidates = []
    dependency_candidates = []

    # ======================================
    # IDENTIFY REPOSITORY FILES
    # ======================================

    for item in tree_data["tree"]:

        if item.get("type") != "blob":
            continue

        if item.get("mode") == "120000":
            continue

        path = item.get("path", "")

        file_path = PurePosixPath(path)

        # Skip unnecessary directories
        if any(
            part in SKIP_DIRECTORIES
            for part in file_path.parts
        ):
            continue

        # Skip oversized files
        if item.get("size", 0) > MAX_FILE_SIZE:
            continue

        # Identify source files
        if file_path.suffix.lower() in SUPPORTED_EXTENSIONS:

            source_candidates.append(path)

        # Identify dependency manifests
        elif is_dependency_manifest(path):

            dependency_candidates.append(path)

    # ======================================
    # PREPARE RESULT STORAGE
    # ======================================

    files = {}

    dependency_files = {}

    total_size = 0

    limited = (
        tree_data.get("truncated", False)
        or len(source_candidates) > MAX_FILES
        or len(dependency_candidates) > MAX_MANIFEST_FILES
    )

    # ======================================
    # FETCH DEPENDENCY MANIFESTS FIRST
    # ======================================

    for path in dependency_candidates[:MAX_MANIFEST_FILES]:

        try:

            content = fetch_raw_file(
                owner,
                repo,
                branch,
                path
            )

        except ValueError:

            limited = True
            continue

        file_size = len(content.encode("utf-8"))

        if file_size > MAX_FILE_SIZE:
            limited = True
            continue

        if total_size + file_size > MAX_TOTAL_SIZE:

            limited = True
            break

        dependency_files[path] = content

        total_size += file_size

    # ======================================
    # FETCH SOURCE CODE FILES
    # ======================================

    for path in source_candidates[:MAX_FILES]:

        try:

            content = fetch_raw_file(
                owner,
                repo,
                branch,
                path
            )

        except ValueError:

            limited = True
            continue

        file_size = len(content.encode("utf-8"))

        if file_size > MAX_FILE_SIZE:
            limited = True
            continue

        if total_size + file_size > MAX_TOTAL_SIZE:

            limited = True
            break

        files[path] = content

        total_size += file_size

    # ======================================
    # RETURN REPOSITORY DATA
    # ======================================

    return {

        "owner": owner,

        "repo": repo,

        "branch": branch,

        "files": files,

        "dependency_files": dependency_files,

        "limited": limited

    }