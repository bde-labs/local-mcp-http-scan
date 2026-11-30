"""Pure source classification rules."""
import io
import re
import tokenize
from dataclasses import dataclass
from typing import List, Optional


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
HOST_HEADER = re.compile(r'''(?<![A-Za-z0-9_])(?:req|request)\.headers(?:[ \t]*\[[ \t]*(["'])(?i:host)\1[ \t]*\]|[ \t]*\.get[ \t]*\([ \t]*(["'])(?i:host)\2[ \t]*\)|[ \t]*\.(?i:host)(?![A-Za-z0-9_]))''')
CONSTRUCTOR = re.compile(r'(?:StreamableHTTPServerTransport|SSEServerTransport)[ \t]*\(')
GUARD = re.compile(r'(?:enableDnsRebindingProtection[ \t]*:[ \t]*true|hostHeaderValidation[ \t]*\(|createMcpExpressApp[ \t]*\()')
WILDCARD_LIST = re.compile(r'''\[[ \t]*(["'])\*\1[ \t]*,?[ \t]*\]''')
REGEX_PREFIX_WORDS = frozenset(('return', 'case', 'throw', 'else', 'yield', 'await', 'typeof',
                                'of', 'in', 'instanceof', 'delete', 'void', 'new', 'do', 'extends', 'default'))


def js_code_only(text: str, slash_offsets: Optional[List[int]] = None, literal_spans: Optional[List[tuple]] = None, literal_starts: Optional[List[int]] = None) -> str:
    """Mask comments and string literals for conservative guard detection."""
    result = list(text)
    state = 'code'
    quote = ''
    quote_start = None
    regex_class = False
    last_char = ''
    last_word = ''
    last_word_property = False
    word = ''
    word_property = False
    parens = []  # type: List[tuple[bool, int]]
    last_paren_start = None  # type: int | None
    braces = []  # type: List[bool]
    after_control = False
    template_expressions = []  # type: List[int]
    i = 0
    while i < len(text):
        char = text[i]
        following = text[i + 1] if i + 1 < len(text) else ''
        if state == 'code':
            if char.isspace():
                if word:
                    last_word, word = word, ''
                    last_word_property = word_property
                i += 1
                continue
            if char.isalnum() or char in '_$':
                if not word:
                    word_property = last_char == '.'
                if len(word) < 11:
                    word += char
                last_char = char
                after_control = False
                i += 1
                continue
            previous_word = word or last_word
            previous_property = word_property if word else last_word_property
            if word:
                last_word = word
                last_word_property = word_property
            word = ''
            if char == '/' and following in ('/', '*'):
                state = 'line' if following == '/' else 'block'
                result[i] = result[i + 1] = ' '
                i += 2
                continue
            if char in '+-' and following == char:
                is_postfix = bool(last_char and (last_char.isalnum() or last_char in '_$)]}'))
                last_char, last_word = ('v' if is_postfix else char), ''
                after_control = False
                i += 2
                continue
            if (char == '!' and following != '=' and not after_control and previous_word not in REGEX_PREFIX_WORDS
                    and last_char and (last_char.isalnum() or last_char in '_$)]}')):
                # A TypeScript non-null assertion ends an expression.
                last_char, last_word = 'v', ''
                after_control = False
                i += 1
                continue
            if char == '/':
                if slash_offsets is not None and not slash_offsets:
                    slash_offsets.append(i)
                if (not last_char or last_char in '=(:,[!&|?{};+-*/%^~<>'
                        or after_control
                        or (previous_word in REGEX_PREFIX_WORDS and not previous_property)):
                    state = 'regex'
                    regex_class = False
                    result[i] = ' '
                    last_char, last_word = 'v', ''
                    after_control = False
                    i += 1
                    continue
            if char == '(':
                parens.append((not previous_property and previous_word in ('if', 'while', 'for', 'with', 'switch', 'catch'), i))
                after_control = False
            elif char == ')':
                after_control, last_paren_start = parens.pop() if parens else (False, None)
            else:
                after_control = False
            closed_object = False
            if template_expressions and char == '{':
                template_expressions[-1] += 1
            elif template_expressions and char == '}':
                template_expressions[-1] -= 1
                if template_expressions[-1] == 0:
                    template_expressions.pop()
                    state, quote = 'string', '`'
                    quote_start = None
                    result[i] = ' '
                    last_char, last_word = 'v', ''
                    i += 1
                    continue
            if char == '{':
                # Function expressions finish as values, unlike function declarations.
                preceding = ''.join(result[max(0, i - 512):i])
                function_prefix = (''.join(result[max(0, last_paren_start - 512):last_paren_start])
                                   if last_char == ')' and last_paren_start is not None else '')
                function_expr = bool(re.search(
                    r'(?:[=(:,]|\breturn\b)\s*(?:async\s+)?function(?:\s*\*\s*(?:[A-Za-z_$][\w$]*)?|\s+[A-Za-z_$][\w$]*)?\s*$',
                    function_prefix))
                class_expr = bool(re.search(
                    r'(?:[=(:,]|\breturn\b)\s*class(?:\s+[A-Za-z_$][\w$]*)?(?:\s+extends\s+[^;{}]+)?\s*$', preceding))
                braces.append(bool(last_char and last_char in '=([,:?') or previous_word in ('return', 'yield') or function_expr or class_expr)
            elif char == '}':
                closed_object = braces.pop() if braces else False
            if char in ("'", '"', '`'):
                state, quote = 'string', char
                quote_start = i
                if literal_starts is not None:
                    literal_starts.append(i)
                result[i] = ' '
                last_char, last_word = 'v', ''
            else:
                last_char, last_word = ('v' if closed_object else char), ''
        elif state == 'line':
            if char in '\r\n\u2028\u2029':
                state = 'code'
            else:
                result[i] = ' '
        elif state == 'block':
            if char == '*' and following == '/':
                result[i] = result[i + 1] = ' '
                state = 'code'
                i += 2
                continue
            if char not in '\r\n':
                result[i] = ' '
        elif state == 'regex':
            if char in '\r\n\u2028\u2029':
                state = 'code'
            elif char == '\\' and following:
                result[i] = ' '
                if following not in '\r\n':
                    result[i + 1] = ' '
                i += 2
                continue
            else:
                result[i] = ' '
                if char == '[':
                    regex_class = True
                elif char == ']' and regex_class:
                    regex_class = False
                elif char == '/' and not regex_class:
                    state = 'code'
        else:
            if quote == '`' and char == '$' and following == '{':
                result[i] = result[i + 1] = ' '
                template_expressions.append(1)
                state = 'code'
                last_char, last_word, word = '', '', ''
                i += 2
                continue
            if char == '\\' and following:
                result[i] = ' '
                if following not in '\r\n':
                    result[i + 1] = ' '
                i += 2
                continue
            if char not in '\r\n':
                result[i] = ' '
            if char == quote:
                if literal_spans is not None and quote_start is not None and quote in ("'", '"'):
                    literal_spans.append((quote_start, i + 1))
                state = 'code'
        i += 1
    return ''.join(result)


def python_code_only(text: str) -> str:
    """Mask comments and ordinary strings, but keep uncertain f-strings raw."""
    result = list(text)
    # Tokenize universal newlines, then map each row back to the original
    # source offset. This preserves CRLF after explicit line continuations.
    normalized = text.replace('\r\n', '\n').replace('\r', '\n')
    starts = [0] + [match.end() for match in re.finditer(r'\r\n|\r|\n', text)]
    try:
        fstring_depth = 0
        for token in tokenize.generate_tokens(io.StringIO(normalized).readline):
            if token.type == getattr(tokenize, 'FSTRING_START', -1):
                fstring_depth += 1
                continue
            if token.type == getattr(tokenize, 'FSTRING_END', -1):
                fstring_depth -= 1
                continue
            if fstring_depth:
                continue
            if token.type == tokenize.ERRORTOKEN and not token.string.isspace():
                return text
            if token.type not in (tokenize.STRING, tokenize.COMMENT):
                continue
            if token.type == tokenize.STRING:
                prefix = re.match(r"(?i)[rubf]*", token.string).group(0)
                if 'f' in prefix.lower():
                    continue
            start = starts[token.start[0] - 1] + token.start[1]
            end = starts[token.end[0] - 1] + token.end[1]
            for i in range(start, end):
                if text[i] not in '\r\n':
                    result[i] = ' '
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return text
    return ''.join(result)


def classify_line(path: str, line_no: int, line: str) -> List[Finding]:
    findings = []  # type: List[Finding]
    if (any(token in line for token in HOST_TOKENS) or HOST_HEADER.search(line)) and re.search(LOCAL, line):
        findings.append(Finding(path, line_no, 'host-header-as-peer', HOST_DETAIL))
    allow = re.search(IDENT_LEFT + r'allow_origins' + IDENT_RIGHT + r'[ \t]*=', line) and WILDCARD_LIST.search(line)
    cors_call = re.search(IDENT_LEFT + r'cors' + IDENT_RIGHT + r'\(', line)
    empty = re.search(IDENT_LEFT + r'cors' + IDENT_RIGHT + r'\([ \t]*(?:\{[ \t]*\})?[ \t]*\)', line)
    origin = re.search(r'''origin[ \t]*:[ \t]*(?:"\*"|'\*')''', line)
    if allow or empty or (cors_call and origin):
        findings.append(Finding(path, line_no, 'wildcard-cors', CORS_DETAIL))
    host_assign = re.search(IDENT_LEFT + r'host' + IDENT_RIGHT + r'[ \t]*[=:][ \t]*' + BIND, line)
    default = re.search(r'default[ \t]*=.*' + BIND, line) and re.search(IDENT_LEFT + r'(?:host|HOST)' + IDENT_RIGHT, line)
    getenv = ('os.getenv("HOST",' in line or "os.getenv('HOST'," in line) and re.search(BIND, line)
    process = 'process.env.HOST' in line and ('||' in line or '??' in line) and re.search(BIND, line)
    listen = re.search(r'''\.listen[ \t]*\([ \t]*(?:[A-Za-z_$][A-Za-z0-9_.$]*|[0-9]+|["'][0-9]+["'])[ \t]*,[ \t]*''' + BIND + r'[ \t]*[,)]', line)
    if host_assign or default or getenv or process or listen:
        findings.append(Finding(path, line_no, 'bind-all-default', BIND_DETAIL))
    return findings


def classify_file(path: str, text: str) -> List[Finding]:
    findings = []  # type: List[Finding]
    lower = path.lower()
    js = lower.endswith(('.ts', '.js', '.mts', '.cts', '.mjs', '.cjs')) and not lower.endswith('.d.ts')
    slashes = []  # type: List[int]
    literals = []  # type: List[tuple]
    literal_starts = []  # type: List[int]
    code = js_code_only(text, slashes, literals, literal_starts) if js else ''
    pattern_code = list(code)
    for start in literal_starts:
        pattern_code[start] = '@'  # Preserve a nonempty token for masked strings.
    for start, end in literals:
        value = text[start + 1:end - 1]
        if (value.lower() == 'host' or value in ('localhost', '127.0.0.1', '::1',
                                                  '0.0.0.0', '::', '*') or value.isascii() and value.isdigit()):
            pattern_code[start:end] = text[start:end]
    pattern_code = ''.join(pattern_code)
    python_code = python_code_only(text) if lower.endswith('.py') else ''
    guarded = bool(GUARD.search(code)) if js else False
    confident_guard = bool(GUARD.search(code[:slashes[0]])) if slashes else guarded
    code_lines = []  # type: List[str]
    pattern_lines = []  # type: List[str]
    if js:
        offset = 0
        for raw_line in text.splitlines(keepends=True):
            code_lines.append(code[offset:offset + len(raw_line)])
            pattern_lines.append(pattern_code[offset:offset + len(raw_line)])
            offset += len(raw_line)
    offset = 0
    raw_lines = text.splitlines(keepends=True)
    for number, line in enumerate(text.splitlines(), 1):
        # Once slash syntax appears, lexical interpretation can be ambiguous.
        # Keep raw-line checks from that point so masking cannot hide a risk.
        safe_mask = js and (not slashes or offset + len(raw_lines[number - 1]) <= slashes[0])
        findings.extend(classify_line(path, number, pattern_lines[number - 1] if safe_mask else line))
        raw_matches = list(CONSTRUCTOR.finditer(line)) if js else []
        code_match = CONSTRUCTOR.search(code_lines[number - 1]) if js else None
        if (js and not guarded and code_match) or (lower.endswith('.py') and re.search(r'enable_dns_rebinding_protection[ \t]*=[ \t]*False', python_code[offset:offset + len(raw_lines[number - 1])])):
            findings.append(Finding(path, number, 'transport-without-guard', TRANSPORT_DETAIL))
        elif (js and slashes and raw_matches and not confident_guard
              and (guarded or any(offset + match.start() >= slashes[0] for match in raw_matches))):
            findings.append(Finding(path, number, 'transport-analysis-uncertain',
                                    'slash syntax can hide a constructor or guard; manual review required'))
        offset += len(raw_lines[number - 1])
    return findings
