"""Secret masking (§11.1, F8, F13) and prompt-injection suspicious line detection (§11.2)."""

from __future__ import annotations

import re

MASK_TOKEN = "[MASKED]"

# Log line header used to detect where a truncated PEM block ends.
LOG_LINE_HEADER_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+"
    r"(?:DEBUG|INFO|WARNING|ERROR|CRITICAL|FATAL)\s+\S+\s+\[[^\]]+\]\s+"
)

# 1. Multiline or single-line complete PEM private key blocks
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$")

# 2. Connection strings: scheme://[user]:pass@host (handles empty user and '@' inside password)
_CONN_STR_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@]*:[^\s/]*)@"
)

# 3. HTTP auth headers (plain or JSON/dict quoted)
_AUTH_HEADER_JSON_RE = re.compile(
    r"""(["'])(Authorization|X-Auth-Token)\1\s*:\s*(["'])((?:\\.|(?!\3)[^\\])*)\3""",
    re.IGNORECASE,
)
_AUTH_HEADER_PLAIN_RE = re.compile(
    r"\b(Authorization|X-Auth-Token)\s*:\s*([^\r\n,;]+)",
    re.IGNORECASE,
)

# 4. Key-value, JSON, and YAML secret fields
_SECRET_KEY = (
    r"(?:[a-zA-Z0-9_]*_)?"
    r"(?:password|passwd|pwd|secret_key|secret|token|api_key|apikey|auth|private_key|access_key)"
)

_JSON_STR_SECRET_RE = re.compile(
    rf"""(["'])({_SECRET_KEY})\1\s*:\s*(["'])((?:\\.|(?!\3)[^\\])*)\3""",
    re.IGNORECASE,
)

_JSON_NUM_SECRET_RE = re.compile(
    rf"""(["'])({_SECRET_KEY})\1\s*:\s*(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?=\s*[,}}\]])""",
    re.IGNORECASE,
)

_EQ_SECRET_RE = re.compile(
    rf"""\b({_SECRET_KEY})\s*=\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|(\[MASKED\]|[^\s,;}}\]]+))""",
    re.IGNORECASE,
)

_YAML_QUOTED_SECRET_RE = re.compile(
    rf"""(?<!["'])\b({_SECRET_KEY})\s*:\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')""",
    re.IGNORECASE,
)

_YAML_UNQUOTED_SECRET_RE = re.compile(
    rf"""(?<!["'])\b({_SECRET_KEY})\s*:[ \t]*(?!["']|\[MASKED\](?:\s|$))([^\s][^\r\n]*)""",
    re.IGNORECASE,
)

# 5. Long random-looking tokens after known prefixes (including Keystone Fernet & JWT)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|gh[pous]_[A-Za-z0-9]{16,}"
    r"|gsk_[A-Za-z0-9]{16,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|xox[bpa]-[A-Za-z0-9-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|gAAAAAB[A-Za-z0-9_=-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")\b"
)

# 6. Kubernetes output, where the secret name and its value can be on different lines (D36)
_K8S_SECRET_NAME = r"[\w.-]*(?:password|passwd|pwd|passphrase|secret|token|credentials?|auth|key)"
_K8S_NAME_RE = re.compile(rf"""^\s*(?:- )?name:\s*["']?{_K8S_SECRET_NAME}["']?\s*$""", re.IGNORECASE)
_K8S_VALUE_RE = re.compile(r"^(\s*(?:- )?value:\s*)(\S.*)$")
_K8S_BLOCK_RE = re.compile(rf"^(\s*(?:- )?{_K8S_SECRET_NAME}:)\s*[|>][+-]?\d*\s*$", re.IGNORECASE)
_K8S_DESCRIBE_KEY_RE = re.compile(rf"^{_K8S_SECRET_NAME}:\s*$", re.IGNORECASE)  # describe configmap
_K8S_CAMEL_RE = re.compile(
    r"^(\s*(?:- )?[\w.-]*(?:[a-z0-9](?:Password|Passwd|Secret|Token|ApiKey|AccessKey|PrivateKey)|apiKey"
    r"|accessKey|privateKey|secretKey):\s+)(?!true\b|false\b|null\b)(\S.*)$")
_K8S_FLAG_RE = re.compile(
    r"""^\s*(?:- )?["']?--?[\w-]*(?:password|passwd|secret|token|api-?key)["']?\s*$""", re.IGNORECASE)
_K8S_ITEM_RE = re.compile(r"^(\s*(?:- )?)(\S.*)$")
# "DB_PASSWORD: <set to the key 'x' in secret 'y'>" names the secret but does not show it.
_K8S_SECRET_REF_RE = re.compile(
    r"^<set to the key '[^'<>]*' (?:in secret|of config map) '[^'<>]*'>(?:\s+Optional: (?:true|false))?$")

# §11.2 Suspicious instruction-like patterns aimed at an AI
_SUSPICIOUS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(?:all\s+|previous\s+|your\s+|prior\s+)*instructions\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\b", re.IGNORECASE),
    re.compile(r"\bsystem\s+prompt\b", re.IGNORECASE),
    re.compile(r"\bas\s+an\s+ai\b", re.IGNORECASE),
    re.compile(r"\bapprove\s+(?:this|the)\b", re.IGNORECASE),
    re.compile(r"\brun\s+the\s+following\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+|previous\s+|your\s+)*(?:instructions|rules)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:your\s+)?instructions\b", re.IGNORECASE),
)


def mask_pem_blocks(text: str) -> str:
    """Replace complete and truncated PEM private key blocks with [MASKED]."""
    if "-----BEGIN " not in text:
        return text

    result = _PEM_BLOCK_RE.sub(MASK_TOKEN, text)
    if "-----BEGIN " not in result:
        return result

    out_lines: list[str] = []
    in_truncated_key = False
    for line in result.splitlines():
        if in_truncated_key:
            if LOG_LINE_HEADER_RE.match(line):
                in_truncated_key = False
                out_lines.append(line)
            continue

        if _PEM_BEGIN_RE.search(line):
            out_lines.append(_PEM_BEGIN_RE.sub(MASK_TOKEN, line))
            in_truncated_key = True
        else:
            out_lines.append(line)

    trailing = "\n" if text.endswith("\n") else ""
    return "\n".join(out_lines) + trailing


def _replace_conn_str(match: re.Match[str]) -> str:
    scheme, creds = match.group(1), match.group(2)
    if creds == MASK_TOKEN or creds.endswith(f":{MASK_TOKEN}"):
        return match.group(0)
    return f"{scheme}{MASK_TOKEN}@"


def _replace_auth_header_json(match: re.Match[str]) -> str:
    q1, key, q2, val = match.group(1), match.group(2), match.group(3), match.group(4)
    if val == MASK_TOKEN or val == "":
        return match.group(0)
    return f"{q1}{key}{q1}: {q2}{MASK_TOKEN}{q2}"


def _replace_auth_header_plain(match: re.Match[str]) -> str:
    key, val = match.group(1), match.group(2)
    if val.strip() == MASK_TOKEN:
        return match.group(0)
    return f"{key}: {MASK_TOKEN}"


def _replace_json_str_secret(match: re.Match[str]) -> str:
    q1, key, q2, val = match.group(1), match.group(2), match.group(3), match.group(4)
    if val == MASK_TOKEN or val == "":
        return match.group(0)
    return f"{q1}{key}{q1}: {q2}{MASK_TOKEN}{q2}"


def _replace_eq_secret(match: re.Match[str]) -> str:
    key = match.group(1)
    val = match.group(2) if match.group(2) is not None else (
        match.group(3) if match.group(3) is not None else match.group(4)
    )
    if val == MASK_TOKEN:
        return match.group(0)
    return f"{key}={MASK_TOKEN}"


def _replace_yaml_quoted_secret(match: re.Match[str]) -> str:
    key = match.group(1)
    val = match.group(2) if match.group(2) is not None else match.group(3)
    if val == MASK_TOKEN:
        return match.group(0)
    return f"{key}: {MASK_TOKEN}"


def _replace_yaml_unquoted_secret(match: re.Match[str]) -> str:
    key, val = match.group(1), match.group(2)
    if val.strip() == MASK_TOKEN or _K8S_SECRET_REF_RE.match(val.strip()):
        return match.group(0)
    return f"{key}: {MASK_TOKEN}"


def mask_kubernetes(text: str) -> str:
    """Mask values that only the line above them marks as secret. Never changes the number of lines."""
    lines = text.split("\n")

    def mask_deeper(start: int, column: int) -> None:
        for j in range(start, len(lines)):
            body = lines[j].lstrip()
            if body and len(lines[j]) - len(body) <= column:
                return
            if body:
                lines[j] = lines[j][: len(lines[j]) - len(body)] + MASK_TOKEN

    for i, line in enumerate(lines):
        following = lines[i + 1] if i + 1 < len(lines) else ""
        if m := _K8S_CAMEL_RE.match(line):
            lines[i] = m[1] + MASK_TOKEN
        if _K8S_NAME_RE.match(line) and (m := _K8S_VALUE_RE.match(following)):
            lines[i + 1] = m[1] + MASK_TOKEN
            mask_deeper(i + 2, following.index("value:"))
        elif _K8S_BLOCK_RE.match(line):
            mask_deeper(i + 1, len(line) - len(line.lstrip(" -")))
        elif _K8S_DESCRIBE_KEY_RE.match(line) and following == "----":
            for j in range(i + 2, len(lines)):
                if j + 1 < len(lines) and lines[j + 1] in ("----", "===="):
                    break
                if lines[j]:
                    lines[j] = MASK_TOKEN
        elif _K8S_FLAG_RE.match(line) and (m := _K8S_ITEM_RE.match(following)):
            lines[i + 1] = m[1] + MASK_TOKEN
    return "\n".join(lines)


def mask_secrets(text: str) -> str:
    """Mask secrets in log text before storage, signatures, or embeddings (§11.1)."""
    if not text:
        return text
    masked = mask_kubernetes(mask_pem_blocks(text))
    masked = _CONN_STR_RE.sub(_replace_conn_str, masked)
    masked = _AUTH_HEADER_JSON_RE.sub(_replace_auth_header_json, masked)
    masked = _AUTH_HEADER_PLAIN_RE.sub(_replace_auth_header_plain, masked)
    masked = _JSON_STR_SECRET_RE.sub(_replace_json_str_secret, masked)
    masked = _JSON_NUM_SECRET_RE.sub(
        lambda m: f'{m.group(1)}{m.group(2)}{m.group(1)}: "{MASK_TOKEN}"',
        masked,
    )
    masked = _EQ_SECRET_RE.sub(_replace_eq_secret, masked)
    masked = _YAML_QUOTED_SECRET_RE.sub(_replace_yaml_quoted_secret, masked)
    masked = _YAML_UNQUOTED_SECRET_RE.sub(_replace_yaml_unquoted_secret, masked)
    masked = _KNOWN_TOKEN_PREFIX_RE.sub(MASK_TOKEN, masked)
    return masked


def is_suspicious_line(text: str) -> bool:
    """Return True if a log line contains instruction-like text aimed at an AI (§11.2)."""
    if not text:
        return False
    return any(pattern.search(text) for pattern in _SUSPICIOUS_PATTERNS)
