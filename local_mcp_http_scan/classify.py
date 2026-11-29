"""Pure source classification rules."""
import re
from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    detail: str


HOST_DETAIL = 'Host header used as a localhost peer check https://github.com/advisories/GHSA-2gpf-2492-q9jh'
CORS_DETAIL = 'wildcard CORS origin https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-rvjm-7hvp-f868'
BIND_DETAIL = 'default bind address is all interfaces https://github.com/advisories/GHSA-9x8x-crjq-g64h'
TRANSPORT_DETAIL = 'file-level; a guard in another file needs a manual look https://github.com/advisories/GHSA-833v-v58w-294h'
IDENT_LEFT = r'(?<![A-Za-z0-9_])'
IDENT_RIGHT = r'(?![A-Za-z0-9_])'
LOCAL = r'''(?:"(?:localhost|127\.0\.0\.1|::1)"|'(?:localhost|127\.0\.0\.1|::1)')'''
BIND = r'''(?:"(?:0\.0\.0\.0|::)"|'(?:0\.0\.0\.0|::)')'''
HOST_TOKENS = ('request.url.hostname', 'request.headers["host"]', "request.headers['host']", 'request.headers.get("host")', "request.headers.get('host')", 'req.hostname', 'req.headers.host')
CONSTRUCTOR = re.compile(r'(?:StreamableHTTPServerTransport|SSEServerTransport)[ \t]*\(')
GUARD = re.compile(r'(?:enableDnsRebindingProtection[ \t]*:[ \t]*true|hostHeaderValidation[ \t]*\(|createMcpExpressApp[ \t]*\()')


def classify_line(path: str, line_no: int, line: str) -> List[Finding]:
    findings = []  # type: List[Finding]
    if any(token in line for token in HOST_TOKENS) and re.search(LOCAL, line):
        findings.append(Finding(path, line_no, 'host-header-as-peer', HOST_DETAIL))
    allow = re.search(IDENT_LEFT + r'allow_origins' + IDENT_RIGHT + r'[ \t]*=', line) and ('["*"]' in line or "['*']" in line)
    cors_call = re.search(IDENT_LEFT + r'cors' + IDENT_RIGHT + r'\(', line)
    empty = re.search(IDENT_LEFT + r'cors' + IDENT_RIGHT + r'\([ \t]*\)', line)
    origin = re.search(r'''origin[ \t]*:[ \t]*(?:"\*"|'\*')''', line)
    if allow or empty or (cors_call and origin):
        findings.append(Finding(path, line_no, 'wildcard-cors', CORS_DETAIL))
    host_assign = re.search(IDENT_LEFT + r'host' + IDENT_RIGHT + r'[ \t]*[=:][ \t]*' + BIND, line)
    default = re.search(r'default[ \t]*=.*' + BIND, line) and re.search(IDENT_LEFT + r'(?:host|HOST)' + IDENT_RIGHT, line)
    getenv = ('os.getenv("HOST",' in line or "os.getenv('HOST'," in line) and re.search(BIND, line)
    process = 'process.env.HOST' in line and '||' in line and re.search(BIND, line)
    if host_assign or default or getenv or process:
        findings.append(Finding(path, line_no, 'bind-all-default', BIND_DETAIL))
    return findings


def classify_file(path: str, text: str) -> List[Finding]:
    findings = []  # type: List[Finding]
    lower = path.lower()
    js = lower.endswith(('.ts', '.js', '.mts', '.cts', '.mjs', '.cjs')) and not lower.endswith('.d.ts')
    guarded = bool(GUARD.search(text))
    for number, line in enumerate(text.splitlines(), 1):
        findings.extend(classify_line(path, number, line))
        if (js and not guarded and CONSTRUCTOR.search(line)) or (lower.endswith('.py') and re.search(r'enable_dns_rebinding_protection[ \t]*=[ \t]*False', line)):
            findings.append(Finding(path, number, 'transport-without-guard', TRANSPORT_DETAIL))
    return findings
