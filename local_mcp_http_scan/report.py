"""Sort and render findings safely."""
from typing import List, Tuple
from .classify import Finding, classify_file
from .load import Snapshot

ORDER = {name: index for index, name in enumerate(('too-large', 'not-utf8', 'host-header-as-peer', 'wildcard-cors', 'bind-all-default', 'bind-host-uncertain', 'transport-without-guard', 'transport-analysis-uncertain'))}


def scan(snapshot: Snapshot) -> List[Finding]:
    findings = list(snapshot.notes)
    for path, text in snapshot.files:
        findings.extend(classify_file(path, text))
    return sorted(findings, key=lambda finding: (finding.path, finding.line, ORDER[finding.rule]))


def render(findings: List[Finding], scanned: int) -> Tuple[str, int]:
    if not findings:
        return ('no findings ({} files scanned)\n'.format(scanned), 0)
    lines = ['{}:{}: {}: {}\n'.format(f.path.encode('unicode_escape').decode('ascii'), f.line, f.rule, f.detail) for f in findings]
    lines.append('findings: {} ({} files scanned)\n'.format(len(findings), scanned))
    return (''.join(lines), 1)
