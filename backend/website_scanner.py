import socket
import ssl
import ipaddress
import http.client
import json

from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, urljoin, quote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


TIMEOUT = 6

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS"),
    ("Content-Security-Policy", "CSP"),
    ("X-Content-Type-Options", "MIME protection"),
    ("X-Frame-Options", "Clickjacking protection"),
    ("Referrer-Policy", "Referrer protection"),
    ("Permissions-Policy", "Browser permissions"),
]


def normalize_url(url):

    url = url.strip()

    if not url:
        raise ValueError("Please enter a website URL.")

    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid website URL.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed.")

    port = parsed.port

    if port not in (None, 80, 443):
        raise ValueError("Only standard HTTP/HTTPS ports are supported.")

    hostname = parsed.hostname.lower().rstrip(".")

    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Local addresses are not allowed.")

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid hostname.")

    netloc = f"[{hostname}]" if ":" in hostname else hostname

    return urlunsplit((
        parsed.scheme,
        netloc,
        parsed.path or "/",
        parsed.query,
        ""
    ))


def resolve_public_ip(host, port):

    try:
        addresses = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM
        )

    except socket.gaierror:
        raise ValueError("DNS lookup failed.")

    ips = sorted({
        record[4][0].split("%")[0]
        for record in addresses
    })

    if not ips:
        raise ValueError("No IP addresses found.")

    for address in ips:

        ip = ipaddress.ip_address(address)

        if not ip.is_global:
            raise ValueError(
                "Private or non-public IP address blocked."
            )

    return ips


def request_website(url):

    parsed = urlsplit(url)

    host = parsed.hostname

    scheme = parsed.scheme

    port = 443 if scheme == "https" else 80

    ips = resolve_public_ip(host, port)

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    last_error = None

    for address in ips:

        raw_socket = None
        active_socket = None

        try:

            raw_socket = socket.create_connection(
                (address, port),
                timeout=TIMEOUT
            )

            raw_socket.settimeout(TIMEOUT)

            active_socket = raw_socket

            tls_info = None

            if scheme == "https":

                context = ssl.create_default_context()

                active_socket = context.wrap_socket(
                    raw_socket,
                    server_hostname=host
                )

                certificate = active_socket.getpeercert()

                cipher = active_socket.cipher()

                expiry = certificate.get("notAfter")

                days_remaining = None

                if expiry:

                    expiry_date = datetime.strptime(
                        expiry,
                        "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)

                    days_remaining = (
                        expiry_date - datetime.now(timezone.utc)
                    ).days

                tls_info = {
                    "status": "VALID",
                    "protocol": active_socket.version(),
                    "cipher": cipher[0] if cipher else "Unknown",
                    "cipher_bits": cipher[2] if cipher else None,
                    "expires": expiry,
                    "days_remaining": days_remaining
                }

            request_path = quote(
                path,
                safe="/%:@!$&'()*+,;=-._~?"
            )

            request_text = (
                f"HEAD {request_path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: RepoGuard/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            )

            active_socket.sendall(
                request_text.encode("ascii")
            )

            response = http.client.HTTPResponse(active_socket)

            response.begin()

            status = response.status

            headers = {
                key.lower(): value.strip()
                for key, value in response.getheaders()
            }

            response.close()

            return status, headers, tls_info

        except ssl.SSLCertVerificationError:

            raise ValueError(
                "SSL certificate validation failed."
            ) from None

        except (OSError, ssl.SSLError, http.client.HTTPException) as error:

            last_error = error

        finally:

            for sock in (active_socket, raw_socket):

                if sock:

                    try:
                        sock.close()
                    except OSError:
                        pass

    raise ValueError(
        f"Website connection failed: {type(last_error).__name__}"
    )


def fetch_website(url):

    redirects = []

    current_url = normalize_url(url)

    for _ in range(5):

        status, headers, tls = request_website(current_url)

        location = headers.get("location")

        if status in (301, 302, 303, 307, 308) and location:

            next_url = normalize_url(
                urljoin(current_url, location)
            )

            redirects.append({
                "from": current_url,
                "to": next_url,
                "status": status
            })

            current_url = next_url

            continue

        return {
            "final_url": current_url,
            "status": status,
            "headers": headers,
            "tls": tls,
            "redirects": redirects
        }

    raise ValueError("Maximum redirects exceeded.")


def check_domain(host):

    try:

        domain = host[4:] if host.startswith("www.") else host

        try:
            ipaddress.ip_address(host)

            return {
                "domain": host,
                "registrar": "Not applicable",
                "registration_date": "Not available",
                "expiry_date": "Not available"
            }

        except ValueError:
            pass

        req = Request(
            f"https://rdap.org/domain/{quote(domain, safe='')}",
            headers={
                "User-Agent": "RepoGuard/1.0",
                "Accept": "application/rdap+json"
            }
        )

        with urlopen(req, timeout=5) as response:

            data = json.loads(
                response.read(512 * 1024)
            )

        events = {
            event.get("eventAction", "").lower():
            event.get("eventDate", "")
            for event in data.get("events", [])
        }

        registrar = "Not supplied"

        for entity in data.get("entities", []):

            if "registrar" in entity.get("roles", []):

                vcard = entity.get("vcardArray", [])

                if len(vcard) > 1:

                    for item in vcard[1]:

                        if item[0] == "fn":
                            registrar = item[3]
                            break

                break

        return {
            "domain": data.get("ldhName", domain),
            "registrar": registrar,
            "registration_date": events.get(
                "registration", "Not supplied"
            ),
            "expiry_date": events.get(
                "expiration", "Not supplied"
            )
        }

    except (
        HTTPError,
        URLError,
        TimeoutError,
        OSError,
        ValueError,
        KeyError,
        TypeError
    ):

        return {
            "domain": host,
            "registrar": "Unavailable",
            "registration_date": "Unavailable",
            "expiry_date": "Unavailable"
        }


def scan_website(url):

    initial_url = normalize_url(url)

    parsed = urlsplit(initial_url)

    hostname = parsed.hostname

    addresses = resolve_public_ip(
        hostname,
        443 if parsed.scheme == "https" else 80
    )

    result = fetch_website(initial_url)

    findings = []

    # SECURITY HEADERS

    header_results = []

    for header, description in SECURITY_HEADERS:

        value = result["headers"].get(header.lower())

        header_results.append({
            "name": header,
            "description": description,
            "present": bool(value),
            "value": value or "Missing"
        })

        if not value:

            findings.append({
                "severity": "LOW",
                "issue": f"Missing {header}",
                "recommendation": description
            })

    # TLS ANALYSIS

    tls = result["tls"]

    if tls:

        if (
            tls["days_remaining"] is not None
            and tls["days_remaining"] <= 30
        ):

            findings.append({
                "severity": "MEDIUM",
                "issue": "SSL certificate expires soon",
                "recommendation": "Renew the SSL certificate."
            })

        if tls["protocol"] not in ("TLSv1.2", "TLSv1.3"):

            findings.append({
                "severity": "MEDIUM",
                "issue": "Weak TLS protocol",
                "recommendation": "Use TLS 1.2 or TLS 1.3."
            })

    # HTTP REDIRECT CHECK

    http_url = urlunsplit((
        "http",
        parsed.netloc,
        parsed.path or "/",
        parsed.query,
        ""
    ))

    if parsed.scheme == "http":

        http_result = result

    else:

        http_result = fetch_website(http_url)

    redirect_status = (
        bool(http_result["redirects"])
        and urlsplit(
            http_result["final_url"]
        ).scheme == "https"
    )

    if not redirect_status:

        findings.append({
            "severity": "MEDIUM",
            "issue": "HTTP to HTTPS redirect not detected",
            "recommendation": "Configure HTTP to HTTPS redirection."
        })

    # DOMAIN INFORMATION

    domain = check_domain(hostname)

    return {

        "url": initial_url,

        "final_url": result["final_url"],

        "status_code": result["status"],

        "redirect_count": len(result["redirects"]),

        "dns": {
            "hostname": hostname,
            "addresses": addresses
        },

        "tls": tls or {
            "status": "NOT APPLICABLE",
            "protocol": "HTTP"
        },

        "headers": header_results,

        "http_redirect": {
            "status": "PASS" if redirect_status else "CHECK",
            "final_url": http_result["final_url"],
            "redirect_count": len(http_result["redirects"])
        },

        "domain": domain,

        "findings": findings
    }