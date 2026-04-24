"""Module for validating parameters and safe connectivity checks."""
import logging
import os
import ipaddress
from urllib.parse import urlparse

import requests
import validators

logger = logging.getLogger(__name__)

def _get_requests_verify():
    """Return verify param for requests: True/False or CA bundle path."""
    # Preferred: explicit CA bundle path.
    ca_bundle = os.getenv("DTRG_CA_BUNDLE") or os.getenv("REQUESTS_CA_BUNDLE")
    if ca_bundle:
        return ca_bundle
    # Default: verify TLS certs.
    tls_verify = os.getenv("DTRG_TLS_VERIFY", "true").lower() in ("true", "1", "t", "yes", "y")
    return tls_verify


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_private_or_local_ip(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
    )


def check_trusted_url(url: str) -> None:
    """SSRF guard: allow only explicitly trusted hosts.

    Configure with env `DTRG_TRUSTED_HOSTS` as comma-separated hostnames.
    If not set, behaves permissively (to keep backwards compatibility),
    but corporate deployments should set it.
    """
    trusted_hosts_raw = os.getenv("DTRG_TRUSTED_HOSTS", "").strip()
    if not trusted_hosts_raw:
        return

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    trusted = {h.strip().lower() for h in trusted_hosts_raw.split(",") if h.strip()}

    if not host or host not in trusted:
        raise ValueError("Untrusted host. Contact administrator.")

    # Extra safety: if user gives IP literal, reject private/local by default.
    # If you need internal DT by IP, add hostname to DNS and whitelist it.
    if _is_ip_literal(host) and _is_private_or_local_ip(host):
        raise ValueError("IP address targets are not allowed.")


def check_format_url(url: str) -> str:
    """ Check existence and format url to <protocol://domain/api/v1/> """
    logger.debug(f"Checking URL format: {url}")
    if not validators.url(url):
        logger.error(f"Invalid URL provided: {url}")
        raise ValueError("URL not valid")
    url = url.split("/api/v")[0] + "/api/v1/"
    check_trusted_url(url)
    logger.debug(f"Formatted URL: {url}")
    return url

def check_token(token: str, url: str) -> dict[str, str]:
    """ Check existence token and trying to connect to DT. Return correct headers """
    logger.debug(f"Validating token for URL: {url}")
    if not token:
        logger.error("Token not set")
        raise ValueError("Token not set")
    headers = {
        "X-Api-Key": token
    }
    try:
        res = requests.get(url + "project", headers=headers, verify=_get_requests_verify(), timeout=30)
        if res.status_code != 200:
            logger.warning(f"Connection failed. Status: {res.status_code}, Response: {res.text}")
            raise ConnectionError("Something wrong with connection. Check your parameters")
    except requests.RequestException as e:
        logger.exception(f"Exception occurred while checking token: {str(e)}")
        raise ConnectionError("Failed to connect to server")
    logger.debug("Token validated successfully")
    return headers

def check_project(project: str) -> str:
    """ Check existence project """
    logger.debug("Validating project: {project}")
    if not project:
        logger.error("Project not set")
        raise ValueError("Project not set")
    return project
