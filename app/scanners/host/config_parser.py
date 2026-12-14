"""Parsers for cryptographic directives in server configuration files.

Returns structured observations; the caller turns them into assets. Only *enabled* settings are
reported: negated cipher-string tokens (``!RC4``) and disable-lists (``jdk.tls.disabledAlgorithms``)
are never reported as in-use algorithms.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.engine.algorithms import normalize_tls_version

ALL_TLS = ["SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
WEAK_CIPHER_TOKENS = {"RC4": "RC4", "DES": "DES", "3DES": "3DES", "DES-CBC3-SHA": "3DES", "NULL": "NULL",
                      "ENULL": "NULL", "MD5": "HMAC-MD5", "EXP": "EXPORT", "EXPORT": "EXPORT", "ANULL": "ANON",
                      "ADH": "ANON", "AECDH": "ANON"}
CIPHER_KEYWORDS = {"ALL", "HIGH", "MEDIUM", "LOW", "DEFAULT", "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT", "@STRENGTH",
                   "SECLEVEL", "PROFILE=SYSTEM", "SSLV3", "TLSV1", "TLSV1.2", "AES", "AESGCM", "CHACHA20", "ECDHE",
                   "EECDH", "EDH", "DHE", "KRSA", "AECDH", "SHA", "SHA1", "SHA256", "SHA384", "AES128", "AES256",
                   "CAMELLIA", "RSA", "ECDSA", "PSK", "SRP", "KECDHE", "KEDH", "ARIA", "FIPS", "+AESGCM"}


@dataclass
class ConfigObservation:
    kind: str                                    # tls | ssh | postgres | mysql | jsse
    directive: str
    line: int
    raw: str
    tls_versions_enabled: list[str] = field(default_factory=list)
    minimum_version: str | None = None
    cipher_suites: list[str] = field(default_factory=list)
    weak_cipher_classes: list[str] = field(default_factory=list)
    ssh_algorithms: list[str] = field(default_factory=list)
    ssh_category: str | None = None              # kex | ciphers | macs | hostkey
    settings: dict[str, str] = field(default_factory=dict)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _apache_protocols(value: str) -> list[str]:
    enabled: set[str] = set()
    for tok in value.split():
        sign = tok[0] if tok[0] in "+-" else "+"
        name = tok.lstrip("+-").lower()
        if name == "all":
            targets = {"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}
        else:
            v = normalize_tls_version(name)
            targets = {v} if v else set()
        enabled = enabled | targets if sign == "+" else enabled - targets
    return sorted(enabled, key=ALL_TLS.index)


def _versions_list(value: str) -> list[str]:
    out = []
    for tok in re.split(r"[\s,]+", value):
        v = normalize_tls_version(tok.strip("'\";"))
        if v:
            out.append(v)
    return sorted(set(out), key=ALL_TLS.index)


def _cipher_string(value: str) -> tuple[list[str], list[str]]:
    suites, weak = [], []
    for tok in re.split(r"[:\s,]+", value.strip("'\";")):
        if not tok or tok.startswith(("!", "-")):
            continue
        t = tok.lstrip("+").upper()
        if t in WEAK_CIPHER_TOKENS:
            weak.append(WEAK_CIPHER_TOKENS[t])
            continue
        if t in CIPHER_KEYWORDS or t.startswith("@") or "=" in t:
            continue
        if re.search(r"(AES|DES|RC4|CHACHA|CAMELLIA|NULL|IDEA|SEED|ARIA)", t):
            suites.append(tok.lstrip("+"))
    return sorted(set(suites)), sorted(set(weak))


SSH_DIRECTIVES = {"ciphers": "ciphers", "macs": "macs", "kexalgorithms": "kex", "hostkeyalgorithms": "hostkey",
                  "pubkeyacceptedalgorithms": "hostkey", "pubkeyacceptedkeytypes": "hostkey"}


def parse_config(filename: str, text: str) -> list[ConfigObservation]:
    name = filename.lower().rsplit("/", 1)[-1]
    obs: list[ConfigObservation] = []

    def add(**kw):
        obs.append(ConfigObservation(**kw))

    if name in ("sshd_config", "ssh_config") or name.endswith(("sshd_config", ".sshd.conf")):
        for m in re.finditer(r"^\s*(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|"
                             r"PubkeyAcceptedKeyTypes)\s+(\S+)", text, re.M | re.I):
            algs = [a for a in m.group(2).split(",") if a and not a.startswith(("-", "^"))]
            add(kind="ssh", directive=m.group(1), line=_line_of(text, m.start()), raw=m.group(0).strip()[:200],
                ssh_algorithms=[a.lstrip("+") for a in algs], ssh_category=SSH_DIRECTIVES[m.group(1).lower()])
        for m in re.finditer(r"^\s*Protocol\s+([\d,]+)", text, re.M | re.I):
            if "1" in m.group(1).split(","):
                add(kind="ssh", directive="Protocol", line=_line_of(text, m.start()), raw=m.group(0).strip(),
                    settings={"ssh_protocol": m.group(1)})
        return obs

    # nginx
    for m in re.finditer(r"^\s*ssl_protocols\s+([^;]+);", text, re.M):
        add(kind="tls", directive="ssl_protocols", line=_line_of(text, m.start()), raw=m.group(0).strip()[:200],
            tls_versions_enabled=_versions_list(m.group(1)))
    for m in re.finditer(r"^\s*ssl_ciphers\s+['\"]?([^;'\"]+)", text, re.M):
        s, w = _cipher_string(m.group(1))
        add(kind="tls", directive="ssl_ciphers", line=_line_of(text, m.start()), raw=m.group(0).strip()[:200],
            cipher_suites=s, weak_cipher_classes=w)
    # Apache httpd
    for m in re.finditer(r"^\s*SSLProtocol\s+(.+)$", text, re.M | re.I):
        add(kind="tls", directive="SSLProtocol", line=_line_of(text, m.start()), raw=m.group(0).strip()[:200],
            tls_versions_enabled=_apache_protocols(m.group(1)))
    for m in re.finditer(r"^\s*SSLCipherSuite\s+(?:SSL\s+|TLSv1\.3\s+)?(.+)$", text, re.M | re.I):
        s, w = _cipher_string(m.group(1))
        add(kind="tls", directive="SSLCipherSuite", line=_line_of(text, m.start()), raw=m.group(0).strip()[:200],
            cipher_suites=s, weak_cipher_classes=w)
    # OpenSSL config
    for m in re.finditer(r"^\s*MinProtocol\s*=\s*(\S+)", text, re.M):
        add(kind="tls", directive="MinProtocol", line=_line_of(text, m.start()), raw=m.group(0).strip(),
            minimum_version=normalize_tls_version(m.group(1)))
    for m in re.finditer(r"^\s*CipherString\s*=\s*(\S+)", text, re.M):
        s, w = _cipher_string(m.group(1))
        add(kind="tls", directive="CipherString", line=_line_of(text, m.start()), raw=m.group(0).strip()[:200],
            cipher_suites=s, weak_cipher_classes=w)
    # HAProxy
    for m in re.finditer(r"\bssl-min-ver\s+(\S+)", text):
        add(kind="tls", directive="ssl-min-ver", line=_line_of(text, m.start()), raw=m.group(0).strip(),
            minimum_version=normalize_tls_version(m.group(1)))
    for m in re.finditer(r"\bssl-default-bind-ciphers\s+(\S+)", text):
        s, w = _cipher_string(m.group(1))
        add(kind="tls", directive="ssl-default-bind-ciphers", line=_line_of(text, m.start()),
            raw=m.group(0).strip()[:200], cipher_suites=s, weak_cipher_classes=w)
    # PostgreSQL
    if name == "postgresql.conf" or name.endswith("postgresql.conf"):
        for key in ("ssl", "ssl_min_protocol_version", "password_encryption", "ssl_ciphers"):
            for m in re.finditer(rf"^\s*{key}\s*=\s*'?([^'#\n]+)'?", text, re.M):
                val = m.group(1).strip()
                o = ConfigObservation(kind="postgres", directive=key, line=_line_of(text, m.start()),
                                      raw=m.group(0).strip()[:200], settings={key: val})
                if key == "ssl_min_protocol_version":
                    o.minimum_version = normalize_tls_version(val)
                if key == "ssl_ciphers":
                    o.cipher_suites, o.weak_cipher_classes = _cipher_string(val)
                obs.append(o)
    # MySQL / MariaDB
    if name in ("my.cnf", "mysqld.cnf", "my.ini") or name.endswith(".cnf") and "mysql" in filename.lower():
        for m in re.finditer(r"^\s*tls[_-]version\s*=\s*(.+)$", text, re.M):
            add(kind="mysql", directive="tls_version", line=_line_of(text, m.start()), raw=m.group(0).strip(),
                tls_versions_enabled=_versions_list(m.group(1)))
        for m in re.finditer(r"^\s*require[_-]secure[_-]transport\s*=\s*(\S+)", text, re.M):
            add(kind="mysql", directive="require_secure_transport", line=_line_of(text, m.start()),
                raw=m.group(0).strip(), settings={"require_secure_transport": m.group(1)})
    # Tomcat / Java server.xml
    for m in re.finditer(r"(sslEnabledProtocols|protocols)\s*=\s*\"([^\"]+)\"", text):
        if "TLS" in m.group(2).upper() or "SSL" in m.group(2).upper():
            add(kind="tls", directive=m.group(1), line=_line_of(text, m.start()), raw=m.group(0)[:200],
                tls_versions_enabled=_versions_list(m.group(2).replace("+", " ")))
    return obs


CONFIG_FILENAMES = ("sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "ssl.conf", "apache2.conf",
                    "openssl.cnf", "haproxy.cfg", "postgresql.conf", "my.cnf", "mysqld.cnf", "server.xml")
CONFIG_SUFFIXES = (".conf", ".cnf", ".cfg")


def is_config_file(path: str) -> bool:
    base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in CONFIG_FILENAMES or base.endswith(CONFIG_SUFFIXES) or base.endswith("sshd_config")
