"""Error message normalisation and signature hashing (§10.1)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Iterable

import psycopg

# Order matters: more specific tokens (timestamps, request IDs, UUIDs, IPs,
# file paths, inventory hostnames, FQDNs) are replaced before generic numbers so
# placeholders like <TS>, <IP>, and <HOST> (e.g. prod-db01) are preserved and
# normalisation is idempotent (R5).

_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_SYSLOG_TS_RE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)
_REQ_ID_RE = re.compile(r"\breq-[0-9a-fA-F]{6,}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IPV4_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*(?![A-Za-z0-9:])"
)
# General FQDN: >= 3 lowercase DNS labels (letters/digits/hyphens), final label >= 2 letters.
_FQDN_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.){2,}[a-z]{2,15}"
    r"(?![A-Za-z0-9_-]|(?:\.[A-Za-z0-9_-]))"
)
_FILE_EXTENSIONS = frozenset(
    {
        "conf",
        "config",
        "log",
        "yml",
        "yaml",
        "json",
        "ini",
        "cfg",
        "toml",
        "py",
        "sh",
        "bash",
        "deb",
        "rpm",
        "service",
        "socket",
        "sock",
        "j2",
        "txt",
        "md",
        "gz",
        "bz2",
        "xz",
        "tar",
        "zip",
        "pem",
        "crt",
        "key",
        "pid",
        "lock",
        "sql",
        "xml",
        "html",
        "css",
        "js",
        "ts",
        "db",
        "sqlite",
        "tmp",
        "bak",
        "out",
        "err",
    }
)
# File paths after their first component -> /first/<PATH>.
# Preceded by start or delimiter so URLs (http://<HOST>/foo/bar) are not treated as file paths.
_FILE_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s'\"=(\[,]))"
    r"(/[A-Za-z0-9._-]+)/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*|<PATH>)"
)
# Numbers not attached to identifier letters, digits, or version dots (preserves e.g. keystoneauth1, v2.1.0, ED25519).
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_.])\d+(?:\.\d+)?")
_WHITESPACE_RE = re.compile(r"\s+")


def _replace_ipv6(match: re.Match[str]) -> str:
    candidate = match.group(0)
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return candidate
    return "<IP>"


def _replace_fqdn(match: re.Match[str]) -> str:
    candidate = match.group(0)
    labels = candidate.split(".")
    if len(labels) < 3:
        return candidate
    if labels[-1] in _FILE_EXTENSIONS:
        return candidate
    if re.fullmatch(r"v?\d+", labels[0]) and all(lbl.isdigit() for lbl in labels[1:-1]):
        return candidate
    return "<HOST>"


def load_known_hosts(conn: psycopg.Connection) -> tuple[str, ...]:
    """Load the full inventory host list from ops.hosts (§10.1)."""
    rows = conn.execute("SELECT name FROM ops.hosts ORDER BY name").fetchall()
    return tuple(r["name"] for r in rows if r["name"])


def normalise_message(
    message: str,
    known_hosts: Iterable[str] | None = None,
) -> str:
    """Normalise an error/log message for grouping and signature matching (§10.1).

    Idempotent: normalise_message(normalise_message(x)) == normalise_message(x).
    """
    if not message:
        return ""

    text = _ISO_TS_RE.sub("<TS>", message)
    text = _SYSLOG_TS_RE.sub("<TS>", text)
    text = _REQ_ID_RE.sub("<REQ>", text)
    text = _UUID_RE.sub("<UUID>", text)
    text = _IPV4_RE.sub("<IP>", text)
    text = _IPV6_CANDIDATE_RE.sub(_replace_ipv6, text)
    text = _FILE_PATH_RE.sub(r"\1/<PATH>", text)

    if known_hosts:
        hosts_sorted = sorted({h for h in known_hosts if h}, key=len, reverse=True)
        for host in hosts_sorted:
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_.-]){re.escape(host)}(?![A-Za-z0-9_-]|(?:\.[A-Za-z0-9_-]))"
            )
            text = pattern.sub("<HOST>", text)

    text = _FQDN_CANDIDATE_RE.sub(_replace_fqdn, text)
    text = _NUMBER_RE.sub("<N>", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text


def compute_signature_hash(source: str, normalised_text: str) -> str:
    """Return SHA-256 hex digest of source + normalised text (§10.1)."""
    payload = f"{source}:{normalised_text}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_signature(
    source: str,
    message: str,
    known_hosts: Iterable[str] | None = None,
) -> tuple[str, str]:
    """Return (normalised_text, signature_hash) for a source and raw/masked message."""
    normalised = normalise_message(message, known_hosts=known_hosts)
    return normalised, compute_signature_hash(source, normalised)
