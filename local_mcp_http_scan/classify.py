"""Pure source classification rules."""
import ast
import bisect
import io
import re
import string
import tokenize
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    detail: str


HOST_DETAIL = 'Host header used as a localhost peer check https://github.com/advisories/GHSA-2gpf-2492-q9jh'
CORS_DETAIL = 'wildcard CORS origin https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-rvjm-7hvp-f868'
BIND_DETAIL = 'default bind address is all interfaces https://github.com/advisories/GHSA-9x8x-crjq-g64h'
BIND_UNCERTAIN = 'listen arguments may use an unspecified TCP host; manual review required'
LISTEN_REF = r"(?:\.[ \t]*listen|\[[ \t]*[\"'`]listen[\"'`][ \t]*\])(?:!|\?\.)?"
TRANSPORT_DETAIL = 'file-level; a guard in another file needs a manual look https://github.com/advisories/GHSA-833v-v58w-294h'
IDENT_LEFT = r'(?<![A-Za-z0-9_])'
IDENT_RIGHT = r'(?![A-Za-z0-9_])'
LOCAL = r'''(?:"(?:localhost|127\.0\.0\.1|::1)"|'(?:localhost|127\.0\.0\.1|::1)')'''
LOCAL_HEADER_VALUE = r'(?:localhost|127\.0\.0\.1)(?::[0-9]+)?|::1|\[::1\](?::[0-9]+)?'
LOCAL_HEADER = r'''(?:"(?:''' + LOCAL_HEADER_VALUE + r''')"|'(?:''' + LOCAL_HEADER_VALUE + r''')')'''
BIND = r'''(?:"(?:0\.0\.0\.0|::)"|'(?:0\.0\.0\.0|::)')'''
HOST_TOKENS = ('request.url.hostname', 'request.headers["host"]', "request.headers['host']", 'request.headers.get("host")', "request.headers.get('host')", 'req.hostname', 'req.headers.host')
HOST_HEADER = re.compile(r'''(?<![A-Za-z0-9_])(?:req|request)\.headers(?:[ \t]*\[[ \t]*(["'])(?i:host)\1[ \t]*\]|[ \t]*\.get[ \t]*\([ \t]*(["'])(?i:host)\2[ \t]*\)|[ \t]*\.(?i:host)(?![A-Za-z0-9_]))''')
# dict.get("host", default) still reads the Host header. A fallback value does
# not make that header a trustworthy peer name. The comma starts the default;
# host_reference() then requires the call's matching ")".
HOST_GET_WITH_DEFAULT = re.compile(
    r'''(?<![A-Za-z0-9_])(?:req|request)\.headers\.get[ \t]*\([ \t]*(["'])(?i:host)\1[ \t]*,''')
# Express req.get('host') and req.header('host') are case-insensitive accessors
# for the Host header. They only have that meaning in JavaScript/TypeScript, so
# host_reference() applies this pattern to JS files only (a Python mapping named
# req with a 'host' key is not a Host-header read).
EXPRESS_HOST_ACCESSOR = re.compile(r'''(?<![A-Za-z0-9_$])(?:req|request)[ \t]*\.[ \t]*(?:get|header)[ \t]*\([ \t]*(["'])(?i:host)\1[ \t]*\)''')
# Same-line calls only. A line break before "(" is constructor_split_calls.
CONSTRUCTOR = re.compile(r'(?:StreamableHTTPServerTransport|SSEServerTransport)[ \t]*\(')
_CONSTRUCTOR_NAME = re.compile(r'(?:StreamableHTTPServerTransport|SSEServerTransport)')
_JS_LINE_BREAKS = '\r\n\u2028\u2029'
# The rebinding key may be bare, quoted or computed ({["key"]: true}); quoted
# spellings are rewritten to the bare name before this search (guard_code).
# The option counts only when the literal true is its whole value: it ends at
# a "," or "}" of the object, or at the end of a cut-off file. An expression
# that starts with true, such as true && false, true ? a : b or trueValue,
# may be false at runtime. Transparent parentheses do not change the value,
# so (true) and ((true)) are the same literal. TypeScript suffixes that the
# compiler erases (true as const, true satisfies boolean, a non-null true!)
# leave the literal true, so they may sit inside the parentheses or after
# the closing one.
_ERASED_SUFFIX = (r'(?:[ \t\r\n]*!(?!=)|[ \t\r\n]+(?:as|satisfies)[ \t\r\n]+'
                  r'[A-Za-z_$][A-Za-z0-9_$]*(?:[ \t]*\.[ \t]*[A-Za-z_$][A-Za-z0-9_$]*)*(?:[ \t]*\[[ \t]*\])*)')
# Parentheses around the literal do not change it. Each parenthesis is one
# character, so the run has no depth cap. guard_matches keeps the match only
# when the opening and closing counts are equal.
_TRUE_WRAP = r'(?:[ \t\r\n]*\([ \t\r\n]*)*'
_TRUE_UNWRAP = r'(?:[ \t\r\n]*\))*'
GUARD = re.compile(r'(?:enableDnsRebindingProtection[ \t]*(?:\][ \t]*)?:[ \t]*'
                   + _TRUE_WRAP + r'true(?:' + _ERASED_SUFFIX + r')*' + _TRUE_UNWRAP
                   + r'(?:' + _ERASED_SUFFIX + r')*'
                   + r'(?=[ \t\r\n]*(?:[,}]|\Z))'
                   r'|hostHeaderValidation[ \t]*\(|createMcpExpressApp[ \t]*\()')
GUARD_KEY = 'enableDnsRebindingProtection'
# Words that may sit before a method name in a class, object literal or
# TypeScript interface member: "static async hostHeaderValidation() {".
MEMBER_MODIFIERS = frozenset(('async', 'static', 'get', 'set', 'public', 'private', 'protected',
                              'override', 'readonly', 'abstract', 'declare', 'accessor'))


def _close_paren(code: str, open_paren: int) -> Optional[int]:
    """Index of the ")" that pairs with code[open_paren], or None."""
    depth = 0
    for index in range(open_paren, len(code)):
        char = code[index]
        if char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
            if depth == 0:
                return index if char == ')' else None
            if depth < 0:
                return None
    return None


def guard_declaration(code: str, match, types: Optional['TypeContexts'] = None) -> bool:
    """True when a hostHeaderValidation( or createMcpExpressApp( match declares
    the name (function, method, or member signature) instead of calling it.

    code has comments and string literals masked. A call that is not closed
    on the scanned text stays a call, so a split call still counts as a guard.
    """
    text = match.group(0)
    if not text.endswith('('):
        return False  # enableDnsRebindingProtection: true is a value, not a name.
    start = match.start()
    before = code[:start].rstrip()
    while before.endswith('*'):
        before = before[:-1].rstrip()  # generator: function* name( / *name(
    words = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)\Z', before)
    if words and words.group(1) == 'function':
        return True
    # A method or member declaration without "function" is valid only in a
    # class body, object literal, interface or type literal. In a block or at
    # the top level, "name() {" is a call followed by a block statement.
    if not member_context(code, start, types=types):
        return False
    # A member declaration starts a member: nothing before it on the scanned
    # text but modifiers, after "{", "}", ";", "," or a line start (a
    # semicolonless class field or interface member ends at the line break).
    first = start
    while words and words.group(1) in MEMBER_MODIFIERS:
        first = words.start()
        before = before[:words.start()].rstrip()
        while before.endswith('*'):
            before = before[:-1].rstrip()
        words = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)\Z', before)
    if before and before[-1] not in '{};,' and '\n' not in code[len(before):first]:
        return False
    close = _close_paren(code, match.end() - 1)
    if close is None:
        return False
    after = code[close + 1:].lstrip()
    # "name(...) {" is a method body; "name(...): T" is a TypeScript return
    # type on a method, overload or interface member.
    return after[:1] in ('{', ':')


# Words that end the text before a "{" that opens a statement block. A
# class static block is "static {"; a member named static is "static(" or
# "static =", never a word directly before "{".
BLOCK_KEYWORDS = frozenset(('else', 'try', 'finally', 'do', 'static'))
_SPACE = ' \t\r\n\u2028\u2029'


def _space_back(code: str, position: int) -> int:
    """Index of the last non-space character at or before position, or -1."""
    while position >= 0 and code[position] in _SPACE:
        position -= 1
    return position


def _enclosing_brace(code: str, index: int) -> Optional[int]:
    """Index of the innermost unclosed "{" before index, or None at the top
    level or inside call arguments or an array."""
    depth = 0
    for position in range(index - 1, -1, -1):
        char = code[position]
        if char in ')]}':
            depth += 1
        elif char in '([':
            if depth == 0:
                return None
            depth -= 1
        elif char == '{':
            if depth == 0:
                return position
            depth -= 1
    return None


def _label_start(code: str, colon: int) -> Optional[int]:
    """Start of the name in "name:" at colon when it may be a statement
    label: the name starts a statement (nothing, ";", "{", "}", ")" or
    another label comes before it, or a line break after a complete
    expression). Otherwise None: an object key after ",", a ternary
    branch after "?", or a typed declaration such as "let x:"."""
    end = _space_back(code, colon - 1)
    start = end
    while start >= 0 and (code[start].isalnum() or code[start] in '_$'):
        start -= 1
    start += 1
    if start > end or code[start].isdigit():
        return None
    prev = _space_back(code, start - 1)
    if prev < 0 or code[prev] in ';{}):':
        return start
    word = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)\Z', code[max(0, prev - 63):prev + 1])
    if word and word.group(1) in ('else', 'do'):
        before_word = max(0, prev - 63) + word.start() - 1
        if before_word < 0 or code[before_word] != '.':
            return start
    if (code[prev].isalnum() or code[prev] in '_$]\'"`') and \
            any(char in _JS_LINE_BREAKS for char in code[prev + 1:start]):
        return start
    return None


def member_context(code: str, index: int, types: Optional['TypeContexts'] = None) -> bool:
    """True when code[index] sits directly inside a class body, object
    literal, interface or type literal (the only places where a method or
    member is declared without the "function" keyword).

    code has comments and string literals masked. The innermost unclosed "{"
    before index decides: one after ")", "{", "}", ";", a block keyword
    (including "static" of a class static block) or the start of the text
    opens a block statement; one after "=>" opens a member context when it
    is a TypeScript function return type literal and a block statement
    otherwise; any other "{" (after "=", "(", ",", ":", "[", "return", a
    class or interface name or a type argument list) opens a member context.
    A "{" after "name:" is a labeled block when that name is a statement
    label, which holds when the name itself is not in a member context;
    there it is an object key or a typed member. Label chains are followed
    in a loop, so deep nesting does not recurse.
    """
    while True:
        brace = _enclosing_brace(code, index)
        if brace is None:
            return False
        end = _space_back(code, brace - 1)
        if end < 0 or code[end] in ')};{':
            return False
        if code[end - 1:end + 1] == '=>':
            if types is None:
                types = TypeContexts(code)
            return types.type_brace(brace)
        word = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)\Z', code[max(0, end - 63):end + 1])
        if word and word.group(1) in BLOCK_KEYWORDS:
            return False
        if code[end] != ':' or code[end - 1:end] == ':':
            return True
        label = _label_start(code, end)
        if label is None:
            return True
        index = label


# Placeholders that stand for a skipped bracket group in a compressed head.
_GROUP_MARK = {'{': '\x01', '(': '\x02', '[': '\x03'}
_WORD_END = re.compile(r'([A-Za-z_$][A-Za-z0-9_$]*)\Z')
_INTERFACE_HEAD = re.compile(r'(?<![A-Za-z0-9_$.])interface[ \t\r\n]+[A-Za-z_$][A-Za-z0-9_$]*[^=;]*\Z')
_TYPE_ALIAS_HEAD = re.compile(r'(?<![A-Za-z0-9_$.])type[ \t\r\n]+[A-Za-z_$][A-Za-z0-9_$]*[ \t\r\n]*'
                              r'(?:<[^;]*?>)?[ \t\r\n]*=(?![=>])(?P<body>(?:[^;=]|=>)*)\Z')
# A line break inside a type alias body ends the alias without a semicolon
# when a complete type comes before it and a word starts the next line:
# "type T = string\nexport default {". A type operator word before the
# break (keyof, extends, ...) or "=>" continues the type on the next line.
_ALIAS_LINE_END = re.compile(r'((?<![A-Za-z0-9_$])[A-Za-z0-9_$]+|=>|[\x01\x02\x03\'"`)\]>])[ \t]*[\r\n\u2028\u2029]'
                             r'[ \t\r\n\u2028\u2029]*[A-Za-z_$@#]')
_LINE_REST_BLANK = re.compile(r'[ \t]*[\r\n\u2028\u2029]')
_TYPE_CONTINUE_WORDS = frozenset(('keyof', 'typeof', 'extends', 'infer', 'is', 'as', 'readonly',
                                  'unique', 'new', 'asserts', 'in', 'of', 'satisfies', 'implements', '=>'))
_CLASS_HEAD = re.compile(r'(?<![A-Za-z0-9_$.])class(?![A-Za-z0-9_$])[^;=]*\Z')
_DECLARATOR = re.compile(r'(?<![A-Za-z0-9_$.])(?:const|let|var|using)[ \t\r\n]+'
                         r'(?:[A-Za-z_$][A-Za-z0-9_$]*|[\x01\x03])[ \t\r\n]*!?[ \t\r\n]*\Z')
_CLASS_FIELD = re.compile(r'[ \t]*(?:@[A-Za-z_$][A-Za-z0-9_$.]*\x02?[ \t]*)*(?:(?:public|private|protected|static|readonly|declare|override|abstract|accessor)'
                          r'[ \t]+)*(?:#?[A-Za-z_$][A-Za-z0-9_$]*|\x03)?[ \t]*[?!]?[ \t]*\Z')
# Words right before "{" that make it a type: x as {...}, satisfies {...},
# <T extends {...}>, class A implements {...}.
_TYPE_WORDS = frozenset(('as', 'satisfies', 'extends', 'implements', 'keyof'))
# A line that starts a new statement after a closed "{...}" group ends a
# head: "interface A {}\nclass B {".
_STATEMENT_START = re.compile(r'[ \t]*[\r\n\u2028\u2029][ \t\r\n\u2028\u2029]*[A-Za-z_$@#]')
# The longest head that is read before a "{" or ":"; a type head is short.
HEAD_LIMIT = 2048
# The text before a "{", ":" or "(" whose last word or character is tested.
WINDOW_LIMIT = 256


class TypeContexts:
    """Tells whether an offset in masked TypeScript code sits in a type-only
    context: an interface body, a type alias, a type annotation (variable,
    parameter, class field or return type), a type argument, or an as or
    satisfies type. A property there is erased at runtime, so it is not a
    guard. The bracket structure is read once; each "{" is judged once."""

    def __init__(self, code: str, literal_ends: Iterable[int] = ()) -> None:
        # A masked string literal is blank, so a string type at a line end
        # ("type T = 'a'\n") would read as an empty alias body. Its closing
        # quote is kept there so the alias still ends at that line.
        marked = None  # type: Optional[List[str]]
        for end in literal_ends:
            if end < len(code) and _LINE_REST_BLANK.match(code, end + 1):
                if marked is None:
                    marked = list(code)
                marked[end] = "'"
        if marked is not None:
            code = ''.join(marked)
        self.code = code
        self.parent = {}  # type: dict
        self.close = {}  # type: dict
        self.open_of = {}  # type: dict
        self.memo = {}  # type: dict
        self.openers = []  # type: List[int]
        stack = []  # type: List[int]
        for index, char in enumerate(code):
            if char in '([{':
                self.parent[index] = stack[-1] if stack else None
                self.openers.append(index)
                stack.append(index)
            elif char in ')]}' and stack and code[stack[-1]] + char in ('()', '[]', '{}'):
                # A closer of another kind is left alone: a masked computed
                # key (["key"]) keeps its "]" but not its "[".
                start = stack.pop()
                self.close[start] = index
                self.open_of[index] = start

    def container(self, index: int) -> Optional[int]:
        """The innermost bracket that is open at index, or None."""
        position = bisect.bisect_left(self.openers, index) - 1
        if position < 0:
            return None
        # The nearest opener before index, or else the first of its parents
        # that is still open at index.
        start = self.openers[position]  # type: Optional[int]
        while start is not None and self.close.get(start, len(self.code)) < index:
            start = self.parent[start]
        return start

    def in_type(self, index: int) -> bool:
        start = self.container(index)
        while start is not None:
            if self.code[start] == '{' and self.type_brace(start):
                return True
            start = self.parent[start]
        return False

    def head(self, end: int, stops: str) -> Tuple[int, str]:
        """Walk back from end over code at the same bracket level, with each
        closed group squeezed to one placeholder. Stop after a character in
        stops, at an unclosed bracket, before a "{...}" group that ends the
        previous statement (a line break and a word follow it), or after
        HEAD_LIMIT steps. Returns (stop offset, head text)."""
        parts = []  # type: List[str]
        position = end - 1
        while position >= 0 and len(parts) < HEAD_LIMIT:
            char = self.code[position]
            if char in ')]}' and position in self.open_of:
                if char == '}' and _STATEMENT_START.match(''.join(reversed(parts[-256:]))):
                    break
                start = self.open_of[position]
                parts.append(_GROUP_MARK[self.code[start]])
                position = start - 1
                continue
            if char in '([{' or char in stops:
                break
            parts.append(char)
            position -= 1
        return position, ''.join(reversed(parts))

    def type_brace(self, brace: int) -> bool:
        if brace not in self.memo:
            self.memo[brace] = False  # Breaks any cycle on malformed code.
            self.memo[brace] = self._type_brace(brace)
        return self.memo[brace]

    def window(self, index: int) -> Tuple[int, str]:
        """(base, text): the WINDOW_LIMIT characters before index with
        trailing space removed, so a search anchored at their end stays
        bounded. Only the last word or character of it is tested."""
        base = max(0, index - WINDOW_LIMIT)
        return base, self.code[base:index].rstrip()

    def _type_brace(self, brace: int) -> bool:
        base, before = self.window(brace)
        if before.endswith('=>'):
            return self._arrow_type_brace(base + len(before) - 2)
        return self._type_position(brace)

    def _type_position(self, pos: int, allow_arrow_return: bool = True) -> bool:
        """True when a type expression starting at pos sits in a TypeScript
        type-only position, climbing iteratively out of enclosing tuple
        brackets "[" and parenthesized type groups "("."""
        while True:
            base, before = self.window(pos)
            last = before[-1:]
            if last == ':' and not before.endswith('::'):
                if self._annotation_colon(base + len(before) - 1, allow_arrow_return=allow_arrow_return):
                    return True
            if last == '<' or (last in '|&' and before[-2:-1] != last):
                return True  # Partial<{...}>, A & {...}, | {...}
            word = _WORD_END.search(before)
            if word and word.group(1) in _TYPE_WORDS and before[word.start() - 1:word.start()] != '.':
                return True
            if last == ',' and self._in_type_arguments(base + len(before) - 1):
                return True  # Map<string, {...}>
            stop, text = self.head(pos, ';')
            if _INTERFACE_HEAD.search(text):
                return True
            alias = _TYPE_ALIAS_HEAD.search(text)
            if alias and not _alias_ended(alias.group('body') + 'x'):
                return True
            if stop >= 0 and self.code[stop] == '{':
                return self.type_brace(stop)
            if stop >= 0 and self.code[stop] in '[(':
                pos = stop
                allow_arrow_return = True
                continue
            return False

    def _open_angle(self, close_angle: int) -> Optional[int]:
        """Index of the matching "<" for ">" at close_angle, or None."""
        code = self.code
        depth = 0
        steps = 0
        position = close_angle
        while position >= 0 and steps < HEAD_LIMIT:
            steps += 1
            char = code[position]
            if char in ')]}' and position in self.open_of:
                position = self.open_of[position] - 1
                continue
            if char in '([{;':
                return None
            if char == '>' and (position == 0 or code[position - 1] != '='):
                depth += 1
            elif char == '<':
                depth -= 1
                if depth == 0:
                    return position
            position -= 1
        return None

    def _arrow_type_brace(self, arrow: int) -> bool:
        """True when "{" after "=>" at arrow is a TypeScript function return
        type literal rather than a runtime arrow-function block body."""
        pos = arrow
        unwrapped_paren = False
        while True:
            base, before = self.window(pos)
            if not before.endswith(')'):
                return False
            close_paren = base + len(before) - 1
            open_paren = self.open_of.get(close_paren)
            if open_paren is None:
                return False
            pos = open_paren
            base, before = self.window(pos)
            if before.endswith('>') and not before.endswith('=>'):
                angle = self._open_angle(base + len(before) - 1)
                if angle is not None:
                    pos = angle
                    base, before = self.window(pos)
            word = _WORD_END.search(before)
            if word and word.group(1) == 'new' and before[word.start() - 1:word.start()] != '.':
                pos = base + word.start()
                base, before = self.window(pos)
                word = _WORD_END.search(before)
                if word and word.group(1) == 'abstract' and before[word.start() - 1:word.start()] != '.':
                    pos = base + word.start()
                    base, before = self.window(pos)
            while before.endswith('('):
                pos = base + len(before) - 1
                unwrapped_paren = True
                base, before = self.window(pos)
            if before.endswith('=>'):
                pos = base + len(before) - 2
                continue
            break
        return self._type_position(pos, allow_arrow_return=unwrapped_paren)

    def _in_type_arguments(self, comma: int) -> bool:
        """True when comma separates type arguments: an unclosed < after a
        name comes before it at the same bracket level."""
        _, text = self.head(comma, ';=')
        depth = 0
        for index in range(len(text) - 1, -1, -1):
            char = text[index]
            if char == '>' and text[index - 1:index] != '=':
                depth += 1
            elif char == '<':
                if depth == 0:
                    return bool(_WORD_END.search(text[:index].rstrip()))
                depth -= 1
        return False

    def _annotation_colon(self, colon: int, allow_arrow_return: bool = True) -> bool:
        """True when the ":" at colon starts a type annotation, not an object
        property value, a conditional branch, a label or a case."""
        code = self.code
        base, before = self.window(colon)
        if before.endswith(')') and base + len(before) - 1 in self.open_of:
            return self._return_type(self.open_of[base + len(before) - 1], colon,
                                     allow_arrow_return=allow_arrow_return)
        stop, text = self.head(colon, ',;')
        # The head stops at the bracket that holds it, or else (at "," or
        # ";", a statement break or the step limit) that bracket is looked up.
        outer = stop if stop >= 0 and code[stop] in '([{' else self.container(colon)
        if outer is None:
            return bool(_DECLARATOR.search(text))
        kind = code[outer]
        if kind == '(':
            # In call arguments a ":" belongs to a conditional; only a
            # parameter has a ":" with no "?" before it (opts?: is optional).
            return '?' not in text.rstrip().rstrip('?')
        if kind == '[':
            return False
        if self.type_brace(outer):
            return True
        _, owner = self.head(outer, ';')
        if _CLASS_HEAD.search(owner):
            line = re.split(r'[\r\n\u2028\u2029]', text)[-1]
            return bool(_CLASS_FIELD.match(line))
        if member_context(code, outer + 1, types=self):
            return False  # An object literal: key: {...} is a value.
        return bool(_DECLARATOR.search(text))

    def _return_type(self, open_paren: int, colon: int, allow_arrow_return: bool = True) -> bool:
        """True when the ":" after the parameter list at open_paren starts a
        return type: of a function, a method or an arrow function."""
        code = self.code
        base, before = self.window(open_paren)
        if re.search(r'[A-Za-z0-9_$][ \t]*<[^;=()]*>\Z', before):
            return True  # Generic parameters: f<T>(): {...} is a signature.
        while before.endswith('*'):
            before = before[:-1].rstrip()
        word = _WORD_END.search(before)
        if word and word.group(1) == 'function':
            return True
        if word:
            prior = before[:word.start()].rstrip()
            while prior.endswith('*'):
                prior = prior[:-1].rstrip()
            name = _WORD_END.search(prior)
            if name and name.group(1) == 'function':
                return True
            if member_context(code, base + word.start(), types=self):
                while name and name.group(1) in MEMBER_MODIFIERS:
                    prior = prior[:name.start()].rstrip()
                    name = _WORD_END.search(prior)
                if not prior or prior[-1] in '{};,' or '\n' in before[len(prior):word.start()]:
                    return True
        if not allow_arrow_return:
            return False
        # An arrow function: (a): {...} => body.
        brace = colon + 1
        while brace < len(code) and code[brace] in ' \t\r\n':
            brace += 1
        end = self.close.get(brace)
        return end is not None and code[end + 1:end + 64].lstrip().startswith('=>')


def _balanced_guard_parens(text: str) -> bool:
    """True when the parentheses in a guard match are balanced.

    (true) is the literal. ((true) is not, because one parenthesis is missing.
    A deeper balanced wrap, such as nine pairs, is still the literal.
    """
    return text.count('(') == text.count(')')


def guard_matches(code: str, literal_ends: Iterable[int] = ()):
    """GUARD matches in masked JS code that are calls or the option, not
    declarations and not properties of a TypeScript type. literal_ends are
    the offsets of string literal closing quotes."""
    types = None  # type: Optional[TypeContexts]
    for match in js_identifier_matches(GUARD, code):
        if types is None:
            types = TypeContexts(code, literal_ends)
        if guard_declaration(code, match, types=types):
            continue
        if match.group(0).startswith(GUARD_KEY):
            if not _balanced_guard_parens(match.group(0)):
                continue
            if types.in_type(match.start()):
                continue
            if not guard_key_is_runtime_property(code, match.start(), types=types):
                continue
        yield match


def guard_key_is_runtime_property(code: str, index: int,
                                  types: Optional[TypeContexts] = None) -> bool:
    """True when the guard key at index is a property of a runtime object.

    A JavaScript label, or a semicolonless conditional such as
    `flag ? enableDnsRebindingProtection: true`, is not an option. The key
    must follow `{`, a comma inside that object, or `(` of a call. A file
    may end before that call's object closes.
    """
    pos = index - 1
    while pos >= 0 and code[pos] in ' \t\r\n\u2028\u2029':
        pos -= 1
    if pos < 0:
        return False
    if code[pos] == '(':
        return True
    if code[pos] in '{,':
        return member_context(code, index, types=types)
    return False


def js_identifier_matches(pattern, text):
    # JavaScript identifier continuation includes Unicode marks and joiners.
    # Python's identifier check recognizes Unicode continuation characters.
    for match in pattern.finditer(text):
        previous = text[match.start() - 1:match.start()]
        if not previous or not (previous in '$\u200c\u200d' or ('a' + previous).isidentifier()):
            yield match


def identifier_part(char: str, js: bool) -> bool:
    return bool(char) and ((js and char in '$\u200c\u200d') or ('a' + char).isidentifier())


def _split_scan_index(text: str):
    """Indexes that keep a constructor gap walk linear.

    block_ends[i] is the index of the next '*/' at or after i, or -1.
    break_counts[i] is the number of JavaScript line breaks in text[i:].
    One backward pass fills both. Later names reuse them.
    """
    limit = len(text)
    block_ends = [-1] * (limit + 1)
    break_counts = [0] * (limit + 1)
    found = -1
    index = limit - 1
    while index >= 0:
        if index + 1 < limit and text[index] == '*' and text[index + 1] == '/':
            found = index
        block_ends[index] = found
        break_counts[index] = break_counts[index + 1] + (text[index] in _JS_LINE_BREAKS)
        index -= 1
    return block_ends, break_counts


def constructor_paren_after(text: str, index: int, block_ends: List[int]) -> Optional[int]:
    """Index of "(" after index when only space or comments sit between.

    A line break or a comment may separate a constructor name from its
    argument list. A string or any other token does not. block_ends jumps
    to the next '*/' in constant time, including names inside one comment.
    """
    i = index
    limit = len(text)
    while i < limit:
        char = text[i]
        if char in ' \t\r\n\u2028\u2029':
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < limit else ''
        if char == '/' and nxt == '/':
            i += 2
            while i < limit and text[i] not in _JS_LINE_BREAKS:
                i += 1
            continue
        if char == '/' and nxt == '*':
            end = block_ends[i + 2]
            if end < 0:
                return None
            i = end + 2
            continue
        if char == '(':
            return i
        return None
    return None


def constructor_split_calls(text: str, code: str):
    """Yield the name start of a constructor call whose "(" is on a later line.

    code masks comments and strings. The name must survive that mask. The
    gap is read from text, so a string between the name and "(" is not a call.
    """
    block_ends, break_counts = _split_scan_index(text)
    for match in js_identifier_matches(_CONSTRUCTOR_NAME, code):
        start, end = match.span()
        if code[start:end] != text[start:end]:
            continue
        if identifier_part(text[end:end + 1], True):
            continue
        paren = constructor_paren_after(text, end, block_ends)
        if paren is None:
            continue
        if break_counts[end] != break_counts[paren]:
            yield start


def bounded_name_matches(pattern: str, text: str, js: bool):
    for match in re.finditer(pattern, text):
        start, end = match.span('name')
        before = text[start - 1:start] if start else ''
        after = text[end:end + 1]
        if not identifier_part(before, js) and not identifier_part(after, js):
            yield match


# A bare JavaScript identifier that may contain \uHHHH or \u{H...} escapes.
ESCAPED_IDENT = r'(?:[A-Za-z0-9_$\u200c\u200d]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})+'


def decoded_identifier(text: str) -> Optional[str]:
    """The name a bare identifier with escapes spells (or\\u0069gin is
    origin), or None when it holds no escape or cannot be decoded exactly."""
    if '\\' not in text:
        return None
    return js_string_value(text)


# The JavaScript tokens after which a slash starts a regex literal, not a division.
REGEX_BEFORE = set('(,=:[!&|?{};+-*%~^<>')
REGEX_KEYWORD = re.compile(r'(?<![A-Za-z0-9_$])(?:return|typeof|case|do|else|in|of|new|delete|void|throw|yield|await)\Z')


def postfix_update_before(text: str, end: int) -> bool:
    """True when text[end] closes a postfix ++ or -- (a++, x[i]--, f()++),
    after which a slash is a division. A + or - that is one half of the pair
    is not an operator that can start a regex literal there."""
    if end < 1 or text[end] not in '+-' or text[end - 1] != text[end]:
        return False
    operand = end - 2
    if operand >= 0 and text[operand] == text[end]:
        # A run of three (a++ +/x/) leaves the last sign as a binary operator.
        return False
    while operand >= 0 and text[operand] in ' \t':
        operand -= 1
    if operand < 0:
        return False
    if text[operand] in ')]':
        return True
    if not (text[operand].isalnum() or text[operand] in '_$'):
        return False
    word_start = operand
    while word_start > 0 and (text[word_start - 1].isalnum() or text[word_start - 1] in '_$'):
        word_start -= 1
    return not REGEX_KEYWORD.search(text[word_start:operand + 1])


def regex_literal_end(text: str, index: int) -> Optional[int]:
    """The offset after a regex literal (and its flags) that starts at
    text[index], or None when the slash there is a division, a comment or a
    regex that does not close on its line. Braces and quotes inside a regex
    literal, such as /}/, are pattern text, not delimiters."""
    if text[index] != '/' or text.startswith('//', index) or text.startswith('/*', index):
        return None
    before = index - 1
    while before >= 0 and text[before] in ' \t\r\n\u2028\u2029':
        before -= 1
    if before >= 0 and text[before] not in REGEX_BEFORE and not REGEX_KEYWORD.search(text[max(0, before - 9):before + 1]):
        return None
    if postfix_update_before(text, before):
        return None
    position = index + 1
    in_class = False
    while position < len(text):
        char = text[position]
        if char in '\r\n\u2028\u2029':
            return None
        if char == '\\':
            position += 2
            continue
        if in_class:
            in_class = char != ']'
        elif char == '[':
            in_class = True
        elif char == '/':
            position += 1
            while position < len(text) and (text[position].isalnum() or text[position] in '_$'):
                position += 1
            return position
        position += 1
    return None


def _skip_js_comment(text: str, index: int) -> Optional[int]:
    """Index after a JavaScript /* ... */ or // ... comment at text[index:], or None."""
    if text.startswith('/*', index):
        close = text.find('*/', index + 2)
        return len(text) if close < 0 else close + 2
    if text.startswith('//', index):
        index += 2
        while index < len(text) and text[index] not in _JS_LINE_BREAKS:
            index += 1
        return index
    return None


# A top-level origin key: bare, quoted, or a computed string-literal key
# such as ["origin"] or [`origin`], which names the same property.
CORS_ORIGIN_KEY = r'''(?:origin|"origin"|'origin'|\[[ \t\r\n\u2028\u2029]*(?:"origin"|'origin'|`origin`)[ \t\r\n\u2028\u2029]*\])'''
class ParenValueKey:
    """Matches a top-level origin key whose value is a given literal, also when
    the literal is wrapped in transparent parentheses (origin: ("*")).

    A wrapped value counts only when exactly as many closing parentheses follow
    it, so a comma expression (origin: ("*", allowList)) is not the literal
    itself. The value (wrapped or not) must also end the property: only a
    comma, the closing brace or the end of the text may follow it, so a member
    access (origin: ("*").slice(1)), an operator (origin: (true) && allowList)
    or a conditional (origin: true ? allowList : false) is not the literal."""

    PREFIX = re.compile(CORS_ORIGIN_KEY + r'[ \t\r\n\u2028\u2029]*:[ \t\r\n\u2028\u2029]*')
    # A bare key with identifier escapes, such as or\u0069gin, that JavaScript
    # reads as origin.
    ESCAPED_PREFIX = re.compile(r'(?P<ident>' + ESCAPED_IDENT + r')[ \t\r\n\u2028\u2029]*:[ \t\r\n\u2028\u2029]*')
    TRAIL = re.compile('[ \t\r\n\u2028\u2029]*')

    # Comments do not change the value. The raw-text path (used when an
    # ambiguous slash stops comment masking) still holds them, so
    # origin: "*" /* any */ and origin: true // all count too. A block
    # comment that does not close runs to the end of the text.

    @staticmethod
    def skip_trivia(text: str, index: int) -> int:
        """Index after the spaces, line breaks and comments at text[index:]."""
        while True:
            index = ParenValueKey.TRAIL.match(text, index).end()
            if text.startswith('/*', index):
                close = text.find('*/', index + 2)
                index = len(text) if close < 0 else close + 2
            elif text.startswith('//', index):
                index += 2
                while index < len(text) and text[index] not in _JS_LINE_BREAKS:
                    index += 1
            else:
                return index

    # TypeScript suffixes that the compiler erases ("*" as const,
    # true satisfies boolean, a non-null true!) leave the literal at runtime,
    # also inside or after transparent parentheses: ("*" as const). The whole
    # type is skipped, so "*" as CorsOptions["origin"], "*" as Array<string>
    # and "*" as "*" count too.

    def __init__(self, value: str) -> None:
        self.value = re.compile(value)

    @staticmethod
    def skip_erased(text: str, index: int) -> Optional[int]:
        """Index after the erased TypeScript suffixes at text[index:], or None
        when a type cannot be read up to the end of the property."""
        index = ParenValueKey.skip_trivia(text, index)
        while True:
            rest = _skip_ts_assertions(text[index:], end_brace=True)
            if rest is None:
                return None
            after = ParenValueKey.skip_trivia(text, len(text) - len(rest))
            if after == index:
                return index
            index = after

    def match(self, text: str, pos: int = 0) -> bool:
        prefix = self.PREFIX.match(text, pos)
        if not prefix:
            prefix = self.ESCAPED_PREFIX.match(text, pos)
            if not prefix or decoded_identifier(prefix.group('ident')) != 'origin':
                return False
        index = self.skip_trivia(text, prefix.end())
        wrappers = 0
        while index < len(text) and text[index] == '(':
            wrappers += 1
            index = self.skip_trivia(text, index + 1)
        value = self.value.match(text, index)
        if not value:
            return False
        skipped = self.skip_erased(text, value.end())
        for _ in range(wrappers):
            if skipped is None:
                return False
            index = skipped
            if index >= len(text) or text[index] != ')':
                return False
            skipped = self.skip_erased(text, index + 1)
        if skipped is None:
            return False
        # skip_erased already passed line breaks and comments before the
        # comma or brace (or before the end of a call cut at the end of the
        # text).
        index = skipped
        return index >= len(text) or text[index] in ',}'


# A top-level origin: true property in a cors options literal.
CORS_ORIGIN_TRUE_KEY = ParenValueKey(r'true(?![A-Za-z0-9_$])')


def _js_call_argument(line: str, open_paren: int, js: bool = True) -> str:
    """Return the text inside the balanced call parentheses that start at open_paren.

    Brackets inside string literals, regex literals and (in JavaScript)
    comments are skipped. An unbalanced call (the arguments continue on a
    later line) returns the rest of the line.
    """
    depth = 0
    quote = ''
    index = open_paren
    while index < len(line):
        char = line[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
        elif char in '"\'`':
            quote = char
        elif js and _skip_js_comment(line, index) is not None:
            index = _skip_js_comment(line, index)
            continue
        elif char == '/' and regex_literal_end(line, index) is not None:
            index = regex_literal_end(line, index)
            continue
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
            if depth == 0:
                return line[open_paren + 1:index]
        index += 1
    return line[open_paren + 1:]


def _peel_transparent_parens(text: str) -> str:
    """Drop parentheses that wrap the whole argument.

    `(null)` and `(({}))` become `null` and `{}`. A comma expression
    `(null, opts)` becomes `null, opts`, which is not a lone default.
    Every wrapper is measured in one left-to-right pass. A later layer
    reuses that match instead of scanning the suffix again.
    """
    stripped = text.strip()
    length = len(stripped)
    if length < 2 or stripped[0] != '(':
        return stripped
    # Match of each opener index. Closers pair by depth, same as one scan
    # of the outermost wrapper, so inner layers stay correct after a peel.
    match_of = {}  # type: dict[int, int]
    stack = []  # type: list[int]
    quote = ''
    index = 0
    while index < length:
        char = stripped[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
            index += 1
            continue
        if char in '"\'`':
            quote = char
        elif char == '/' and regex_literal_end(stripped, index) is not None:
            index = regex_literal_end(stripped, index)
            continue
        elif char in '([{':
            stack.append(index)
        elif char in ')]}':
            if stack:
                match_of[stack.pop()] = index
        index += 1
    start = 0
    end = length
    while True:
        while start < end and stripped[start].isspace():
            start += 1
        while end > start and stripped[end - 1].isspace():
            end -= 1
        if end - start < 2 or stripped[start] != '(':
            break
        match_end = match_of.get(start)
        if match_end is None or match_end != end - 1 or stripped[match_end] != ')':
            break
        start += 1
        end = match_end
    return stripped[start:end]


def _closer_index(text: str, open_index: int) -> Optional[int]:
    """Index of the bracket that closes the opener at open_index."""
    if open_index >= len(text) or text[open_index] not in '([{':
        return None
    want = ')]}'['([{'.index(text[open_index])]
    depth = 0
    quote = ''
    index = open_index
    while index < len(text):
        char = text[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
            index += 1
            continue
        if char in '"\'`':
            quote = char
        elif char == '/' and regex_literal_end(text, index) is not None:
            index = regex_literal_end(text, index)
            continue
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
            if depth == 0:
                return index if char == want else None
        index += 1
    return None


def _empty_object_with_erased_suffix(text: str) -> bool:
    """True when text is an empty object plus only erased TypeScript syntax.

    `{} as CorsOptions` and `{}!` are `{}` at runtime. Parentheses may wrap
    only the object, as in `({})!`. Nested wrappers are peeled in a loop, so
    a deep chain of `({})!` does not raise RecursionError. `{} as X && o`
    and `{} != o` are not empty.
    """
    body = text.strip()
    while body.startswith('('):
        close = _closer_index(body, 0)
        if close is None:
            return False
        if not _suffix_is_only_erased(body[close + 1:]):
            return False
        body = body[1:close].strip()
    match = re.match(r'\{[ \t]*\}(.*)\Z', body, re.S)
    if match is None:
        return False
    return _suffix_is_only_erased(match.group(1))


def _suffix_is_only_erased(rest: str) -> bool:
    """True when rest is empty or only TypeScript assertions erased at runtime."""
    after = _skip_ts_assertions(rest)
    return after is not None and not after.strip()


def cors_nullish_argument(argument: str, js: bool) -> bool:
    """True when the cors argument is empty, `{}`, or a JavaScript nullish value.

    Transparent parentheses do not hide it: `cors((null))`, `cors((undefined))`,
    `cors((void 0))` and `cors(({}))` merge the middleware defaults too.
    In JavaScript, an erased suffix does not hide an empty object:
    `cors({} as CorsOptions)` and `cors({}!)` are `cors({})` at runtime.
    """
    inner = _peel_transparent_parens(argument)
    if js and _empty_object_with_erased_suffix(inner):
        return True
    nullish = r'|undefined|null|void[ \t]+0' if js else ''
    return re.fullmatch(r'(?:\{[ \t]*\}' + nullish + r')?', inner) is not None


def cors_closed_nullish(line: str, js: bool) -> bool:
    """True when a closed cors(...) call on this line passes only a default argument."""
    for call in bounded_name_matches(r'(?P<name>cors)[ \t]*\(', line, js):
        open_paren = call.end() - 1
        argument = _js_call_argument(line, open_paren, js)
        end = open_paren + 1 + len(argument)
        if end >= len(line) or line[end] != ')':
            continue
        if cors_nullish_argument(argument, js):
            return True
    return False


# A top-level origin: "*" property in a cors options literal.
CORS_ORIGIN_STAR_KEY = ParenValueKey(r'''(?:"\*"|'\*')''')


def cors_origin_true(line: str, js: bool) -> bool:
    """True when a cors(...) call on this line passes an object literal whose
    own top-level origin property is true (reflect every request Origin).

    Only the object literal passed directly to the matched cors call counts, so
    an unrelated or nested origin: true (metadata objects, sibling statements)
    is not reported.

    Only JavaScript and TypeScript sources count. The npm cors middleware is
    JavaScript, and Python spells the boolean True, so cors({origin: true}) in
    a Python file is an unrelated call with variables, not this option.
    """
    if not js:
        return False
    return cors_option(line, js, CORS_ORIGIN_TRUE_KEY)


def cors_origin_star(line: str, js: bool) -> bool:
    """True when the object literal passed to a cors(...) call on this line has
    a top-level origin: "*" property. An origin: "*" in an unrelated object
    (metadata next to cors({origin: allowList})) is not reported."""
    return cors_option(line, js, CORS_ORIGIN_STAR_KEY)


# A cors call whose name and opening parenthesis may be on different lines.
MULTILINE_CORS_CALL = re.compile(r'(?P<name>cors)[ \t\r\n\u2028\u2029]*\(')


def multiline_cors_wildcard(scan_text: str, js: bool) -> List[int]:
    """Return the offsets of cors calls that span more than one line and
    allow every origin (cors(), cors({}), in JavaScript cors(null),
    cors(undefined) or cors(void 0), origin: "*" or origin: true at the
    top level of the options object).

    Formatters often write cors({\n  origin: "*"\n}), which the per-line
    check cannot see. The call is joined onto one line (line breaks become
    spaces, so offsets in the joined text do not matter) and given to the
    same checks. A call is read up to its balanced closing parenthesis. A
    nested cors call inside it is checked by itself and stands in the outer
    call as the placeholder 0, so cors({ m: cors({origin: x}), origin: "*" })
    still reports the outer call. The calls are read from last to first, so
    each nested call is already measured and is skipped in one step; every
    character is read by one call only and the work stays linear in the file
    size. A nested call that is not closed, or one inside a string, cuts the
    outer call there. The call is read through the loaded text. The loader
    stops at 1 MiB, so a long string property cannot hide a later origin."""
    calls = list(bounded_name_matches(MULTILINE_CORS_CALL.pattern, scan_text, js))
    by_start = {call.start(): index for index, call in enumerate(calls)}
    closes = [None] * len(calls)  # type: List[Optional[int]]
    multiline = [False] * len(calls)
    found = [False] * len(calls)
    for index in range(len(calls) - 1, -1, -1):
        call = calls[index]
        open_paren = call.end() - 1
        limit = len(scan_text)
        pieces = []  # type: List[str]
        spans = any(char in call.group() for char in '\r\n\u2028\u2029')
        depth = 0
        quote = ''
        position = open_paren
        piece_start = open_paren + 1
        while position < limit:
            nested = by_start.get(position) if position > call.start() else None
            if nested is not None:
                if quote or closes[nested] is None:
                    break  # Cut here, as an unclosed call would be.
                pieces.append(scan_text[piece_start:position])
                pieces.append('0')
                spans = spans or multiline[nested]
                position = closes[nested] + 1
                piece_start = position
                continue
            char = scan_text[position]
            if char in '\r\n\u2028\u2029':
                spans = True
            if quote:
                if char == '\\':
                    position += 2
                    continue
                if char == quote:
                    quote = ''
            elif char in '"\'`':
                quote = char
            elif js and _skip_js_comment(scan_text, position) is not None:
                comment_end = _skip_js_comment(scan_text, position)
                if any(c in _JS_LINE_BREAKS for c in scan_text[position:comment_end]):
                    spans = True
                position = comment_end
                continue
            elif char == '/' and regex_literal_end(scan_text, position) is not None:
                position = regex_literal_end(scan_text, position)
                continue
            elif char in '([{':
                depth += 1
            elif char in ')]}':
                depth -= 1
                if depth == 0:
                    closes[index] = position
                    break
            position += 1
        end = closes[index] if closes[index] is not None else min(position, limit)
        pieces.append(scan_text[piece_start:end])
        multiline[index] = spans
        if not spans:
            continue  # One line: the per-line check already saw it.
        argument = ''.join(pieces)
        # A cut call gets no closing parenthesis: its text simply ends, as an
        # unbalanced call on one line does.
        closer = ')' if closes[index] is not None else ''
        # Keep line breaks intact for cors_option so a // line comment on the
        # raw-text path ends at its original line break instead of swallowing a
        # continuation (such as && allowList, .slice(1), or ? a : b) on the
        # next line.
        raw_joined = 'cors(' + argument + closer
        flat = re.sub(r'[\r\n\u2028\u2029]', ' ', argument)
        joined = 'cors(' + flat + closer
        # Only a call that closes is known to be empty; a cut call has more
        # arguments after the cut.
        # cors(undefined), cors(null), cors(void 0) and cors({}) merge the
        # defaults too, also inside transparent parentheses and when a
        # formatter puts the argument on its own line. An erased suffix on
        # an empty object, such as `{} as CorsOptions` or `{}!`, counts too.
        empty = closes[index] is not None and cors_nullish_argument(flat, js)
        if empty or cors_option(raw_joined, js, CORS_ORIGIN_STAR_KEY) or cors_option(raw_joined, js, CORS_ORIGIN_TRUE_KEY) or cors_options_without_origin(joined, js):
            found[index] = True
    return [call.start() for index, call in enumerate(calls) if found[index]]


def cors_option(line: str, js: bool, key: ParenValueKey) -> bool:
    """True when a cors(...) call on this line passes an object literal whose
    own top-level property matches key."""
    for call in bounded_name_matches(r'(?P<name>cors)[ \t]*\(', line, js):
        argument = _js_call_argument(line, call.end() - 1, js)
        stripped = argument.lstrip()
        # Transparent parentheses (cors(({ origin: "*" }))) pass the same
        # object literal, so peel them and require the matching closers later.
        wrappers = 0
        while stripped.startswith('('):
            wrappers += 1
            stripped = stripped[1:].lstrip()
        if not stripped.startswith('{'):
            continue
        if wrappers and not _closed_by_wrappers(stripped, wrappers, js):
            continue
        depth = 0
        quote = ''
        index = 0
        while index < len(stripped):
            char = stripped[index]
            if quote:
                if char == '\\':
                    index += 2
                    continue
                if char == quote:
                    quote = ''
                index += 1
                continue
            if js and _skip_js_comment(stripped, index) is not None:
                index = _skip_js_comment(stripped, index)
                continue
            if depth == 1 and not identifier_part(stripped[index - 1:index], js) and key.match(stripped, index):
                return True
            if char in '"\'`':
                quote = char
            elif char == '/' and regex_literal_end(stripped, index) is not None:
                index = regex_literal_end(stripped, index)
                continue
            elif char in '([{':
                depth += 1
            elif char in ')]}':
                depth -= 1
                if depth == 0:
                    break
            index += 1
    return False


# The start of a top-level property that names origin: a bare, quoted or
# computed string-literal key, a shorthand property ({ origin }), or a method,
# getter or setter with that name.
CORS_ORIGIN_PROPERTY = re.compile(
    r'''(?:(?:get|set|async|static)[ \t]+)?\*?[ \t]*(?:origin|"origin"|'origin'|`origin`|\[[ \t]*(?:"origin"|'origin'|`origin`)[ \t]*\])(?![A-Za-z0-9_$\u200c\u200d])''')


def cors_options_without_origin(line: str, js: bool) -> bool:
    """True when a JavaScript cors(...) call on this line passes a closed object
    literal with no top-level origin property, such as cors({credentials: true}).

    The cors middleware merges its defaults, so a missing origin key keeps the
    default origin "*". The literal must close on the text given and be the
    whole first argument (after transparent parentheses). A spread (...opts)
    or a computed key that is not the string literal "origin" may supply an
    origin, so such an object is not reported."""
    if not js:
        return False
    for call in bounded_name_matches(r'(?P<name>cors)[ \t]*\(', line, js):
        argument = _js_call_argument(line, call.end() - 1)
        stripped = argument.lstrip()
        wrappers = 0
        while stripped.startswith('('):
            wrappers += 1
            stripped = stripped[1:].lstrip()
        if not stripped.startswith('{'):
            continue
        properties = _top_level_properties(stripped)
        if properties is None or not properties:
            continue  # Not closed here, or empty (the empty check covers it).
        # TypeScript assertions (as T, satisfies T, a non-null !) are erased at
        # runtime, so they may follow the literal or any wrapper parenthesis.
        rest = _skip_ts_assertions(stripped[properties[-1][1] + 1:])
        for _ in range(wrappers):
            if rest is None:
                break
            rest = rest.lstrip()
            if not rest.startswith(')'):
                rest = None
                break
            rest = _skip_ts_assertions(rest[1:])
        if rest is None:
            continue
        rest = rest.lstrip()
        # Only the end of the cors argument or the next argument may follow.
        if rest and not rest.startswith(','):
            continue
        unknown = False
        named = False
        for text, _ in properties[:-1]:
            text = _decode_property_key(text.strip())
            if text is None:
                unknown = True  # An escaped key that cannot be decoded exactly.
                continue
            if not text:
                continue
            if text.startswith('...') or (text.startswith('[') and not CORS_ORIGIN_PROPERTY.match(text)):
                unknown = True
            elif CORS_ORIGIN_PROPERTY.match(text):
                named = True
        if not unknown and not named:
            return True
    return False


# The key at the start of a property text: an optional get/set/async/static
# prefix or generator star, an optional computed-key bracket, and then a
# quoted key or an identifier that may contain \uHHHH or \u{H...} escapes.
_PROPERTY_KEY = re.compile(
    r'''(?P<pre>(?:(?:get|set|async|static)[ \t]+)?\*?[ \t]*(?:\[[ \t]*)?)'''
    r'''(?:(?P<quote>["'`])(?P<body>(?:\\.|(?!(?P=quote)).)*)(?P=quote)'''
    r'''|(?P<ident>(?:[A-Za-z0-9_$\u200c\u200d]|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})+))''', re.S)


def _decode_property_key(text: str) -> Optional[str]:
    """Return the property text with its key escapes decoded, so that
    or\\u0069gin or "\\x6frigin" reads as origin. Text whose key has no
    backslash is returned unchanged. Returns None when the key holds an
    escape that cannot be decoded exactly; the caller treats it as unknown."""
    match = _PROPERTY_KEY.match(text)
    if match is None:
        return None if '\\' in text.split(':', 1)[0] else text
    if '\\' not in match.group() and not text[match.end():match.end() + 1] == '\\':
        return text
    if text[match.end():match.end() + 1] == '\\':
        return None  # An identifier escape other than \\u is not valid.
    raw = match.group('body') if match.group('quote') else match.group('ident')
    value = js_string_value(raw)
    if value is None:
        return None
    quote = match.group('quote') or ''
    return match.group('pre') + quote + value + quote + text[match.end():]


# A TypeScript type assertion keyword (x as T, x satisfies T).
_TS_ASSERTION = re.compile(r'(?:as|satisfies)(?![A-Za-z0-9_$\u200c\u200d])')


def _skip_ts_assertions(rest: str, end_brace: bool = False) -> Optional[str]:
    """Skip TypeScript assertions at the start of rest: a non-null ! (not
    !=), or as T / satisfies T, repeated. Returns the text after them, or
    None when a type cannot be read up to the end of the expression. With
    end_brace, a top-level } (the end of an object literal) also ends a type."""
    while True:
        rest = rest[ParenValueKey.skip_trivia(rest, 0):]
        if rest.startswith('!') and not rest.startswith('!='):
            rest = rest[1:]
            continue
        match = _TS_ASSERTION.match(rest)
        if match is None:
            return rest
        after = _skip_ts_type(rest[match.end():], end_brace)
        if after is None:
            return None
        rest = after


def _skip_ts_type(text: str, end_brace: bool = False) -> Optional[str]:
    """Return the text after the TypeScript type at the start of text.

    The type ends at a top-level comma, closing parenthesis, semicolon, or
    a logical operator (&&, ||, ??). A conditional type
    (`T extends U ? A : B`) stays inside the type, including a nested one
    and `infer`. A `?` with no open `extends` is a value ternary and ends
    the type. JavaScript comments inside the type are skipped so operators
    or brackets in comment text do not alter parsing. With end_brace, a
    top-level } also ends a type. Returns None for an empty type, an
    unbalanced bracket, or a conditional that has not closed."""
    closers = []  # type: List[str]
    quote = ''
    index = 0
    extends_open = 0
    conditionals = 0
    has_token = False
    comments = []  # type: List[Tuple[int, int]]
    while index < len(text):
        char = text[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
        elif char in '"\'`':
            quote = char
            has_token = True
        elif text.startswith('/*', index) or text.startswith('//', index):
            end = _skip_js_comment(text, index)
            comments.append((index, end))
            index = end
            continue
        elif text.startswith('=>', index):
            has_token = True
            index += 2
            continue
        elif char in '([{<':
            has_token = True
            closers.append(')]}>'['([{<'.index(char)])
        elif char in ')]}>':
            if not closers:
                if char != ')' and not (end_brace and char == '}'):
                    return None
                break
            if closers.pop() != char:
                return None  # A bracket closed by the wrong kind.
        elif not closers and char == 'e' and _extends_opens_conditional(text, index, comments):
            has_token = True
            extends_open += 1
            index += len('extends')
            continue
        elif not closers and char == '?':
            # `T extends U ? A : B` is erased. A bare `?` is a value ternary,
            # and the first `?` of `??` ends the type the same way.
            if extends_open:
                extends_open -= 1
                conditionals += 1
                index += 1
                continue
            break
        elif not closers and char == ':' and conditionals:
            conditionals -= 1
            index += 1
            continue
        elif not closers and (char in ',;' or text.startswith('&&', index) or text.startswith('||', index)):
            break
        elif not char.isspace():
            has_token = True
        index += 1
    if quote or closers or conditionals or extends_open or not has_token:
        return None
    return text[index:]


def _top_level_properties(stripped: str) -> Optional[List[Tuple[str, int]]]:
    """Split the object literal at the start of stripped into its top-level
    property texts. Each entry is (text, end offset); a final ('', close)
    entry gives the offset of the closing brace. Returns None when the
    object does not close in the text. An object with no properties
    returns an empty list."""
    depth = 0
    quote = ''
    index = 0
    start = 1
    parts = []  # type: List[Tuple[str, int]]
    while index < len(stripped):
        char = stripped[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
        elif char in '"\'`':
            quote = char
        elif char == '/' and regex_literal_end(stripped, index) is not None:
            index = regex_literal_end(stripped, index)
            continue
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
            if depth == 0:
                if not stripped[1:index].strip():
                    return []
                parts.append((stripped[start:index], index))
                parts.append(('', index))
                return parts
        elif char == ',' and depth == 1:
            parts.append((stripped[start:index], index))
            start = index + 1
        index += 1
    return None


def _closed_by_wrappers(stripped: str, wrappers: int, js: bool = False) -> bool:
    """True when the object literal at the start of stripped is followed only by
    the given number of closing parentheses (with optional spaces), so the
    parentheses are transparent and not a comma expression or member access.
    In JavaScript and TypeScript, erased assertions (as T, satisfies T, a
    non-null !) may follow the object or any wrapper, as in
    cors(({ origin: "*" } as const)). A conditional type is part of that
    assertion (`as T extends U ? A : B`). A `?` with no `extends` is a
    value ternary and is not. The runtime value is still the object.
    An object that continues on a later line cannot be checked here, so it
    stays in scope like an unwrapped multi-line literal."""

    def skip(text: str) -> Optional[str]:
        return _skip_ts_assertions(text) if js else text

    depth = 0
    quote = ''
    index = 0
    while index < len(stripped):
        char = stripped[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
        elif char in '"\'`':
            quote = char
        elif js and _skip_js_comment(stripped, index) is not None:
            index = _skip_js_comment(stripped, index)
            continue
        elif char == '/' and regex_literal_end(stripped, index) is not None:
            index = regex_literal_end(stripped, index)
            continue
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
            if depth == 0:
                rest = skip(stripped[index + 1:])
                for _ in range(wrappers):
                    if rest is None:
                        return False
                    rest = rest[ParenValueKey.skip_trivia(rest, 0):] if js else rest.lstrip()
                    if not rest.startswith(')'):
                        return False
                    rest = skip(rest[1:])
                if rest is None:
                    return False
                # Only the end of the cors argument or the next argument may follow.
                rest = rest[ParenValueKey.skip_trivia(rest, 0):] if js else rest.lstrip()
                return not rest or rest.startswith(',')
        index += 1
    return True


def _ascii_name_start(char: str) -> bool:
    """True for the ASCII name characters a member dot may precede."""
    return ('A' <= char <= 'Z') or ('a' <= char <= 'z') or char in '_$'


def _collapse_optional_chains(line: str) -> str:
    """Replace JS optional chains with plain access, in one left-to-right pass.

    `req?.headers` and `req ?. headers` become `req.headers`. `req?.["host"]`
    and `req?.(` drop the `?.`. A digit after `?.` stays, because that is a
    ternary with a decimal literal. Spaces before a chain are part of it.
    """
    if '?' not in line:
        return line
    out: List[str] = []
    pending: List[str] = []
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char in ' \t':
            pending.append(char)
            index += 1
            continue
        if char == '?' and index + 1 < length and line[index + 1] == '.':
            follower = index + 2
            while follower < length and line[follower] in ' \t':
                follower += 1
            if follower < length and (_ascii_name_start(line[follower]) or line[follower] in '[('):
                pending.clear()
                if line[follower] not in '[(':
                    out.append('.')
                index = follower
                continue
        if pending:
            out.extend(pending)
            pending.clear()
        out.append(char)
        index += 1
    out.extend(pending)
    return ''.join(out)


def _collapse_spaced_member_dots(line: str) -> str:
    """Collapse spaces around a member-access dot, in one left-to-right pass.

    `req . headers . host` becomes `req.headers.host`. A dot before `[`, `(`,
    or a digit is not a member access and stays. A long run of spaces, such
    as a masked string, is copied once.
    """
    if '.' not in line:
        return line
    out: List[str] = []
    pending: List[str] = []
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char in ' \t':
            pending.append(char)
            index += 1
            continue
        if char == '.':
            follower = index + 1
            while follower < length and line[follower] in ' \t':
                follower += 1
            if follower < length and _ascii_name_start(line[follower]):
                pending.clear()
                out.append('.')
                index = follower
                continue
        if pending:
            out.extend(pending)
            pending.clear()
        out.append(char)
        index += 1
    out.extend(pending)
    return ''.join(out)


def _prepare_host_line(line: str, js: bool) -> str:
    """Collapse optional chains and spaced member dots before a Host read match."""
    if js:
        line = _collapse_optional_chains(line)
    return _collapse_spaced_member_dots(line)


def _paren_closes(line: str) -> List[int]:
    """Close index of each "(" that _close_paren would pair, else -1.

    One left-to-right pass. A line of many unclosed headers.get calls stays
    linear instead of walking the suffix once per call.
    """
    closes = [-1] * len(line)
    stack: List[int] = []
    for index, char in enumerate(line):
        if char in '([{':
            stack.append(index)
        elif char in ')]}' and stack:
            open_index = stack.pop()
            if line[open_index] == '(' and char == ')':
                closes[open_index] = index
    return closes


def _without_host_get_defaults(line: str, js: bool) -> str:
    """Blank the default argument of headers.get("host", default).

    A loopback literal in that default is the fallback value, not a peer
    check. classify_line looks for the peer literal on what remains.
    """
    line = _prepare_host_line(line, js)
    if HOST_GET_WITH_DEFAULT.search(line) is None:
        return line
    closes = _paren_closes(line)
    chars = list(line)
    for match in HOST_GET_WITH_DEFAULT.finditer(line):
        open_paren = line.rfind('(', match.start(), match.end())
        close = closes[open_paren] if open_paren >= 0 else -1
        if close < 0:
            continue
        for index in range(match.end(), close):
            chars[index] = ' '
    return ''.join(chars)


def host_reference(line: str, js: bool) -> bool:
    line = _prepare_host_line(line, js)
    for token in HOST_TOKENS:
        start = line.find(token)
        while start >= 0:
            end = start + len(token)
            if not identifier_part(line[start - 1:start] if start else '', js) and not (identifier_part(line[end - 1:end], js) and identifier_part(line[end:end + 1], js)):
                return True
            start = line.find(token, start + 1)
    patterns = (HOST_HEADER, EXPRESS_HOST_ACCESSOR) if js else (HOST_HEADER,)
    for match in (m for pattern in patterns for m in pattern.finditer(line)):
        start, end = match.span()
        if not identifier_part(line[start - 1:start] if start else '', js) and not (identifier_part(line[end - 1:end], js) and identifier_part(line[end:end + 1], js)):
            return True
    if HOST_GET_WITH_DEFAULT.search(line) is not None:
        closes = _paren_closes(line)
    else:
        closes = []
    for match in HOST_GET_WITH_DEFAULT.finditer(line):
        open_paren = line.rfind('(', match.start(), match.end())
        close = closes[open_paren] if open_paren >= 0 else -1
        if close < 0:
            continue
        start, end = match.start(), close + 1
        if not identifier_part(line[start - 1:start] if start else '', js) and not (identifier_part(line[end - 1:end], js) and identifier_part(line[end:end + 1], js)):
            return True
    return False


# Builtins whose result holds the elements of their first argument.
VALUE_CONVERSIONS = frozenset(('list', 'tuple', 'set', 'frozenset', 'sorted', 'reversed'))


STATIC_STRING_LIMIT = 4096
# Folding state for a static string longer than STATIC_STRING_LIMIT.
_OVER_LIMIT = object()


def static_string(node: ast.AST) -> Optional[str]:
    """The str value of a statically constructed string expression, or None.

    Folds str constants, f-strings with no replacement fields, + of two
    static strings and * of a static string by an int constant on either
    side ("*" * 2 and 2 * "*" are both "**"). The walk is
    iterative, for + and * alike, so deep chains do not hit the recursion
    limit. A folded value longer than STATIC_STRING_LIMIT characters is None,
    so a chain of repetitions cannot build an unbounded string. While folding,
    an over-limit value is kept as a distinct state, not as None: a later * 0
    still folds it to the empty string, as Python does.
    """
    stack = [(node, False)]
    values: list = []
    while stack:
        current, ready = stack.pop()
        if ready:
            if isinstance(current.op, ast.Add):
                right, left = values.pop(), values.pop()
                if left is None or right is None:
                    folded = None
                elif left is _OVER_LIMIT or right is _OVER_LIMIT:
                    folded = _OVER_LIMIT
                else:
                    folded = left + right
            else:
                text, count = values.pop(), _repeat_count(current)[1]
                if text is None:
                    folded = None
                elif count <= 0:
                    folded = ''
                elif text is _OVER_LIMIT:
                    folded = _OVER_LIMIT
                else:
                    folded = text * count if len(text) * count <= STATIC_STRING_LIMIT else _OVER_LIMIT
            if isinstance(folded, str) and len(folded) > STATIC_STRING_LIMIT:
                folded = _OVER_LIMIT
            values.append(folded)
        elif isinstance(current, ast.Constant):
            values.append(current.value if isinstance(current.value, str) else None)
        elif isinstance(current, ast.JoinedStr):
            parts = current.values
            values.append(''.join(part.value for part in parts)
                          if all(isinstance(part, ast.Constant) and isinstance(part.value, str) for part in parts)
                          else None)
        elif isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            stack.append((current, True))
            stack.append((current.right, False))
            stack.append((current.left, False))
        elif _repeat_count(current) is not None:
            stack.append((current, True))
            stack.append((_repeat_count(current)[0], False))
        else:
            values.append(None)
    return values[0] if values and values[0] is not _OVER_LIMIT else None


def _alias_ended(body: str) -> bool:
    """True when a type alias body has a line break that ends the alias
    statement without a semicolon (see _ALIAS_LINE_END)."""
    for match in _ALIAS_LINE_END.finditer(body):
        if match.group(1) not in _TYPE_CONTINUE_WORDS:
            return True
    return False


def _literal_count(node: ast.AST) -> Optional[int]:
    """The value of an int or bool literal used as a repeat count, with any
    unary plus or minus signs applied (0, +0, -1, -+0, +False), or None.
    Python counts True as 1 and False as 0. A long chain of signs is not
    static."""
    sign = 1
    seen = 0
    while isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        seen += 1
        if seen > 8:
            return None
        if isinstance(node.op, ast.USub):
            sign = -sign
        node = node.operand
    if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
        return sign * int(node.value)
    return None


def _repeat_count(node: ast.AST) -> Optional[Tuple[ast.AST, int]]:
    """(text operand, count) for a * whose one side is a literal int or bool
    count of at most 64 ("*" * 2, 2 * "*", "*" * True, "*" * +0), or None.
    A count of zero or less gives the empty string. The right side is tried
    first."""
    if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult)):
        return None
    for text, count in ((node.left, node.right), (node.right, node.left)):
        value = _literal_count(count)
        if value is not None and value <= 64:
            return text, value
    return None


def _non_positive_count(node: ast.AST) -> bool:
    """True when node is a literal repeat count of zero or less (0, +0,
    False, -1)."""
    value = _literal_count(node)
    return value is not None and value <= 0


def _static_int(node: ast.AST) -> Optional[int]:
    """A non-bool integer literal, including a unary minus, or None."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _static_int(node.operand)
        if inner is not None:
            return -inner
    return None


def _literal_elements(node: ast.AST) -> Optional[List[ast.AST]]:
    """Elements of a list or tuple literal, or None when it is not static."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    if any(isinstance(item, ast.Starred) for item in node.elts):
        return None
    return list(node.elts)


def _static_subscript_elements(node: ast.Subscript):
    """Elements kept by static indexes and slices of a list or tuple literal.

    The result is (elements, as_collection). as_collection is True when the
    outer operation is a slice, so the result is still a collection. It is
    False when the outer operation is an index, so the result is one value.
    Each index applies to the value the previous index selected.
    [["safe", "*"]][0][1:] is ["*"], not a slice of the outer one-element list.
    None means the index is not a literal or the collection is not a literal,
    and the caller follows every element.
    """
    indexes = []  # type: List[ast.AST]
    current = node  # type: ast.AST
    while isinstance(current, ast.Subscript):
        indexes.append(current.slice)
        current = current.value
    elements = _literal_elements(current)
    if elements is None:
        return None
    # True while elements are members of a collection. An index that selects
    # one value sets this False. A later subscript then enters that value when
    # the value is itself a list or tuple literal.
    collection = True
    for offset, index in enumerate(reversed(indexes)):
        last = offset + 1 == len(indexes)
        if not collection:
            if not elements:
                return [], isinstance(node.slice, ast.Slice)
            return None
        if isinstance(index, ast.Slice):
            lower = None if index.lower is None else _static_int(index.lower)
            upper = None if index.upper is None else _static_int(index.upper)
            step = 1 if index.step is None else _static_int(index.step)
            if ((index.lower is not None and lower is None) or
                    (index.upper is not None and upper is None) or
                    step is None or step == 0):
                return None
            elements = elements[lower:upper:step]
            collection = True
        else:
            position = _static_int(index)
            if position is None:
                return None
            if position < 0:
                position += len(elements)
            if position < 0 or position >= len(elements):
                elements = []
                collection = False
            else:
                selected = elements[position]
                nested = None if last else _literal_elements(selected)
                if nested is not None:
                    elements = nested
                    collection = True
                else:
                    elements = [selected]
                    collection = False
    return elements, isinstance(node.slice, ast.Slice)


def wildcard_origin_value(value: ast.AST) -> bool:
    # Follow only the positions that become the value: a conditional's
    # branches, the operands of or/and, the elements of a list, tuple or set
    # (also through +, *, indexing and list()/tuple()-style conversions), and
    # the element of a comprehension. A "*" used
    # elsewhere (a comparison, a call argument, a comprehension's input or
    # filter) is not the value itself.
    #
    # Starlette tests `"*" in allow_origins`. In a collection that is an
    # element test, so only an element equal to "*" allows every origin. For
    # a scalar string it is a substring test, so any string value containing
    # "*" allows every origin. A statically constructed string keeps every
    # literal piece: f-string text, both operands of +, the template of %
    # formatting and of str.format(). The walk is iterative.
    pending = [(value, False)]
    while pending:
        node, element = pending.pop()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and (node.value == '*' if element else '*' in node.value):
                return True
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            pending.extend((item, True) for item in node.elts)
        elif isinstance(node, ast.Starred):
            pending.append((node.value, False))
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            pending.append((node.elt, True))
        elif isinstance(node, ast.IfExp):
            pending.extend(((node.body, element), (node.orelse, element)))
        elif isinstance(node, ast.BoolOp):
            pending.extend((item, element) for item in node.values)
        elif isinstance(node, ast.JoinedStr):
            parts = node.values
            if element:
                if all(isinstance(part, ast.Constant) for part in parts) and \
                        ''.join(str(part.value) for part in parts) == '*':
                    return True
            else:
                pending.extend((part, False) for part in parts if isinstance(part, ast.Constant))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)) and element:
            # An element built by + or * is one string: "*" + ".example.com"
            # is "*.example.com" and "*" * 2 is "**", which are not the
            # wildcard element ("*" * 1 is). Test the folded value; an
            # element that is not static ("*" * n) is not followed.
            if static_string(node) == '*':
                return True
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            pending.extend(((node.left, element), (node.right, element)))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            # ["*"] * 2 repeats the elements; a scalar "*" * 2 repeats the
            # text, which still contains "*". A count of zero or less ("*" * 0, ["*"] * +0, False * ["*"]) gives
            # an empty value, which holds no wildcard.
            if any(_non_positive_count(side) for side in (node.left, node.right)):
                continue
            pending.extend(((node.left, element), (node.right, element)))
        elif isinstance(node, ast.Subscript):
            # A static index or slice keeps only the elements that remain.
            # (["*"])[0:1] still holds "*". ["*"][0:0] and
            # ["*", "https://safe"][1:] do not. A chain applies each index to
            # the value the previous index selected, so [["safe", "*"]][0][1:]
            # is ["*"]. A name or a call is not static, so every element of
            # that collection is still followed.
            if not element:
                resolved = _static_subscript_elements(node)
                if resolved is not None:
                    items, as_collection = resolved
                    pending.extend((item, as_collection) for item in items)
                    continue
            pending.append((node.value, element))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
              and node.func.id in VALUE_CONVERSIONS and node.args):
            # list(["*"]) holds the same elements. Other calls are not followed.
            pending.append((node.args[0], element))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            # The formatted text, including when this expression is one
            # element of a list, tuple, or set. ["%s" % "*"] is ["*"].
            rendered = _percent_rendered(node)
            if rendered is not None:
                if rendered == '*' if element else '*' in rendered:
                    return True
            elif not element:
                # The template's own text, plus a value a conversion selects.
                # "%(*)s" % {"*": "*"} writes the mapped value, not the key.
                pending.append((_template_output(node.left, _percent_literal_text), False))
                pending.extend((value, False) for value in _percent_selected_values(node))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == 'format'):
            # "{0[*]}".format({"*": "*"}) writes the selected value.
            # A star in the field name is not that value. A fully static call
            # uses the whole formatted string, so a spec that pads with "*"
            # counts, and "{:.0s}".format("*") is empty. An element must be
            # exactly "*".
            rendered = _format_rendered(node)
            if rendered is not None:
                if rendered == '*' if element else '*' in rendered:
                    return True
            elif not element:
                pending.append((_template_output(node.func.value, _format_literal_text), False))
                pending.extend((value, False) for value in _format_selected_values(node))
    return False


# One printf-style conversion: an optional (key), flags, width, precision,
# length modifier and the conversion type. "*" as width or precision takes
# its value from the arguments; it is not written to the output.
# The flag set lists zero-pad before the alternate-form mark. The set is
# the same. A hash glued to a digit reads as a private issue number.
_PERCENT_SPEC = re.compile(r'%(?:\([^()]*\))?[0# +\-]*(?:\*|\d+)?(?:\.(?:\*|\d+)?)?[hlL]?([diouxXeEfFgGcrsa%])')


def _percent_literal_text(template: str) -> Optional[str]:
    """The text a %-template writes itself: its pieces outside conversions,
    with %% as "%". None when a "%" does not start a valid conversion."""
    parts = []  # type: List[str]
    position = 0
    while True:
        index = template.find('%', position)
        if index < 0:
            parts.append(template[position:])
            return ''.join(parts)
        parts.append(template[position:index])
        match = _PERCENT_SPEC.match(template, index)
        if match is None:
            return None
        if match.group(0) == '%%':
            parts.append('%')
        position = match.end()


_FORMAT_ALIGN = set('<>^=')


def _brace_matches(text: str) -> Optional[dict]:
    """Map each '{' to the index of its closing '}'.

    One left-to-right pass. None when a brace is unmatched. Later lookups
    do not scan the suffix again.
    """
    stack = []  # type: List[int]
    matches = {}  # type: dict
    for index, char in enumerate(text):
        if char == '{':
            stack.append(index)
        elif char == '}':
            if not stack:
                return None
            matches[stack.pop()] = index
    if stack:
        return None
    return matches


def _nested_spec_span(text: str, body_start: int, body_end: int) -> Optional[Tuple[int, int]]:
    """Format-spec span inside one replacement field, exclusive of its braces.

    body_start is the first character after '{'. body_end is the index of
    the closing '}'. The span is empty when the field has no spec. None when
    the field does not parse. A colon inside brackets belongs to the field
    name (`{1[*]}`).
    """
    depth = 0
    index = body_start
    while index < body_end:
        char = text[index]
        if char == '[':
            depth += 1
        elif char == ']':
            if depth == 0:
                return None
            depth -= 1
        elif depth == 0 and char == ':':
            return (index + 1, body_end)
        elif depth == 0 and char == '!':
            rest = index + 2
            if rest >= body_end:
                return (body_end, body_end)
            if text[rest] == ':':
                return (rest + 1, body_end)
            return None
        index += 1
    return (body_end, body_end)


def _spec_written(tokens: list) -> str:
    """Characters this format spec writes.

    The fill before an align sign is written (`*>9` pads with `*`). A nested
    field can expand to nothing, so `{1}*<2` becomes `*<2` and that star is
    still the fill. A nested field can also supply the align sign
    (`*{1}9` becomes `*>9`), so the character before it is kept. Other
    literal spec text is not written. Nested specs contribute their own fills.
    """
    index = 0
    # Nested fields can be empty. Skip them before the fill and align pair.
    while index < len(tokens) and tokens[index][0] == 'N':
        index += 1
    leading = []  # type: List[str]
    while index < len(tokens) and tokens[index][0] == 'L' and len(leading) < 2:
        leading.append(tokens[index][1])
        index += 1
    fill = ''
    if len(leading) >= 2 and leading[1] in _FORMAT_ALIGN:
        fill = leading[0]
    elif len(leading) == 1 and index < len(tokens) and tokens[index][0] == 'N':
        fill = leading[0]
    nested = []  # type: List[str]
    for kind, value in tokens:
        if kind == 'N':
            nested.append(value)
    return fill + ''.join(nested)


def _format_spec_output(spec: str) -> Optional[str]:
    """Text a format spec writes itself.

    The fill before an align sign is written (`*>9` pads with `*`). A nested
    replacement field is consumed: `{1[*]}` selects an argument and does not
    write the star in that name. A star immediately before that field
    (`*{1}9`) can still be the fill, because the field can be the align
    sign. A star after a field that can be empty (`{1}*<2`) is kept too.
    None when the spec does not parse. Braces are matched once and the
    walk uses an explicit stack, so a deep nest does not rescan each suffix
    or hit the recursion limit.
    """
    matches = _brace_matches(spec)
    if matches is None:
        return None
    # Each frame is [end, index, tokens]. end is exclusive. A token is
    # ('L', char) or ('N', nested output).
    frames = [[len(spec), 0, []]]  # type: List[list]
    while frames:
        end, index, tokens = frames[-1]
        if index >= end:
            result = _spec_written(tokens)
            frames.pop()
            if not frames:
                return result
            frames[-1][2].append(('N', result))
            continue
        char = spec[index]
        if char == '{':
            close = matches.get(index)
            if close is None or close >= end:
                return None
            span = _nested_spec_span(spec, index + 1, close)
            if span is None:
                return None
            frames[-1][1] = close + 1
            spec_start, spec_end = span
            if spec_start == spec_end:
                tokens.append(('N', ''))
            else:
                frames.append([spec_end, spec_start, []])
        elif char == '}':
            return None
        else:
            tokens.append(('L', char))
            frames[-1][1] = index + 1
    return None


def _format_literal_text(template: str) -> Optional[str]:
    """The text a str.format() template writes itself: the literal pieces
    and each format spec's fill (a "*" fill such as {0:*>9} pads with stars).
    A field name such as {0[*]}, including one nested in a spec
    ({0:{1[*]}}), only selects an argument. None when the template does
    not parse."""
    parts = []  # type: List[str]
    try:
        parsed = list(string.Formatter().parse(template))
    except ValueError:
        return None
    for literal, _field, spec, _conversion in parsed:
        parts.append(literal)
        if spec:
            got = _format_spec_output(spec)
            if got is None:
                return None
            parts.append(got)
    return ''.join(parts)


def _mapping_key(node: ast.AST):
    """A static dict key: a string, or an integer constant.

    bool is stored as 0 or 1, matching a format lookup of [0] or [1].
    A unary minus is that negative integer. None when the key is not static.
    """
    if isinstance(node, ast.Constant):
        if type(node.value) is str:
            return node.value
        if type(node.value) is int:
            return node.value
        if type(node.value) is bool:
            return int(node.value)
    return _static_int(node)


def _collect_mapping(node: ast.Dict, found: dict, depth: int = 0) -> bool:
    """Collect deterministic static entries of a dict literal into `found`.

    Returns True when every key (including unpacked dict literals) is static,
    so `found` is the exact mapping. When an unknown key or non-static unpack
    appears, earlier entries are cleared because it may overwrite them, and
    later static keys still deterministically win.
    """
    if depth > 8:
        found.clear()
        return False
    exact = True
    for key, value in zip(node.keys, node.values):
        if key is None:
            if isinstance(value, ast.Dict):
                if not _collect_mapping(value, found, depth + 1):
                    exact = False
            else:
                found.clear()
                exact = False
            continue
        got = _mapping_key(key)
        if got is None:
            found.clear()
            exact = False
            continue
        found[got] = value
    return exact


def _mapping_literal(node: ast.AST) -> Optional[dict]:
    """Static keys of a dict literal, or None when any key is not static."""
    if not isinstance(node, ast.Dict):
        return None
    found = {}  # type: dict
    if not _collect_mapping(node, found):
        return None
    return found


def _deterministic_mapping(node: ast.AST) -> Optional[dict]:
    """Deterministic static entries of a dict literal, or None for non-dicts.

    Constant entries that follow any dynamic key or unpack stay because they
    overwrite earlier keys with the same value.
    """
    if not isinstance(node, ast.Dict):
        return None
    found = {}  # type: dict
    _collect_mapping(node, found)
    return found


def _sequence_literal(node: ast.AST) -> Optional[List[ast.AST]]:
    """Elements of a list or tuple literal, or None when one is starred."""
    if isinstance(node, (ast.List, ast.Tuple)) and not any(
            isinstance(item, ast.Starred) for item in node.elts):
        return list(node.elts)
    return None


def _string_precision(spec: str) -> Optional[int]:
    """How many characters a static %s, %r, or %a precision keeps.

    None when that conversion has no precision, or the precision is a star.
    `%.s` and `%.0s` keep nothing. Width does not remove characters.
    """
    if not spec or spec[-1] not in 'sra':
        return None
    body = spec[1:]
    if body.startswith('('):
        end = body.find(')')
        if end < 0:
            return None
        body = body[end + 1:]
    while body and body[0] in '0# +-':
        body = body[1:]
    if body.startswith('*'):
        body = body[1:]
    else:
        while body and body[0].isascii() and body[0].isdigit():
            body = body[1:]
    if not body.startswith('.'):
        return None
    body = body[1:]
    if body.startswith('*'):
        return None
    digits = []  # type: List[str]
    while body and body[0].isascii() and body[0].isdigit():
        digits.append(body[0])
        body = body[1:]
    if not digits:
        return 0
    trimmed = ''.join(digits).lstrip('0')
    if not trimmed:
        return 0
    if len(trimmed) > 9:
        return None
    return int(trimmed)


def _decimal_exceeds(digits: str, limit: int) -> bool:
    """True when ASCII decimal `digits` denotes an integer strictly above `limit`.

    Compares decimal text directly so inputs past Python's integer-string
    digit limit never raise ValueError.
    """
    if not digits or not digits.isascii() or not digits.isdigit():
        return False
    trimmed = digits.lstrip('0')
    if not trimmed:
        return False
    cap_text = str(limit)
    if len(trimmed) != len(cap_text):
        return len(trimmed) > len(cap_text)
    return trimmed > cap_text


def _bounded_index(digits: str, length: int) -> Optional[int]:
    """Parse non-negative ASCII decimal `digits` if it is strictly below `length`."""
    if length <= 0 or not digits or not digits.isascii() or not digits.isdigit():
        return None
    if _decimal_exceeds(digits, length - 1):
        return None
    trimmed = digits.lstrip('0') or '0'
    return int(trimmed)


def _static_int(node: ast.AST) -> Optional[int]:
    """A static integer, including a unary plus or minus.

    bool is not an integer here. A long chain of signs is not static.
    """
    sign = 1
    seen = 0
    while isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        seen += 1
        if seen > 8:
            return None
        if isinstance(node.op, ast.USub):
            sign = -sign
        node = node.operand
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return sign * node.value
    return None


def _static_float(node: ast.AST) -> Optional[float]:
    """A static float, including a unary plus or minus.

    Preserves negative zero (`-0.0`). A long chain of signs is not static.
    """
    negate = False
    seen = 0
    while isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        seen += 1
        if seen > 8:
            return None
        if isinstance(node.op, ast.USub):
            negate = not negate
        node = node.operand
    if isinstance(node, ast.Constant) and type(node.value) is float:
        return -node.value if negate else node.value
    return None


def _limit_percent_value(node: ast.AST, spec: str, precision=None) -> ast.AST:
    """The text a static conversion writes, when that text is static.

    `precision` overrides the spec. A negative precision writes nothing.
    A static %c code point becomes the one character it writes. Static
    non-string operands for %s, %r, and %a become their emitted text.
    """
    if not spec:
        return node
    if spec[-1] == 'c':
        code = _static_int(node)
        if code is not None and 0 <= code <= 0x10FFFF:
            return ast.Constant(value=chr(code))
        if isinstance(node, ast.Constant) and type(node.value) is str and len(node.value) == 1:
            return ast.Constant(value=node.value)
        return node
    if spec[-1] not in 'sra':
        return node
    value = _format_argument(node)
    if value is _MISSING:
        return node
    if precision is None:
        precision = _string_precision(spec)
    if type(value) is str and precision is None:
        return node
    if spec[-1] == 'r':
        text = repr(value)
    elif spec[-1] == 'a':
        text = ascii(value)
    else:
        text = str(value)
    if precision is not None:
        if precision < 0:
            return ast.Constant(value='')
        text = text[:precision]
    return ast.Constant(value=text)


def _percent_selected_values(node: ast.BinOp) -> List[ast.AST]:
    """Values a %-operation writes when the template and arguments are static.

    A star width, a star precision, and a mapping key are not written.
    The value that position or key selects is written. A static %s, %r, or
    %a precision keeps only that many characters of a static string, so
    `"%.0s" % "*"` does not write the star. A `*` precision that is a static
    integer, including a unary minus, is the same limit. A negative precision
    writes nothing. A static %c code point becomes the one character it
    writes, so `"%c" % 42` writes "*". None of those values is returned when
    the template is not a constant string or does not parse.
    """
    template = node.left
    if not isinstance(template, ast.Constant) or type(template.value) is not str:
        return []
    text = template.value
    slots = []  # type: List[tuple]
    mapping = False
    positional = False
    position = 0
    while True:
        index = text.find('%', position)
        if index < 0:
            break
        match = _PERCENT_SPEC.match(text, index)
        if match is None:
            return []
        spec = match.group(0)
        position = match.end()
        if spec == '%%':
            continue
        body = spec[1:]
        key = None
        if body.startswith('('):
            end = body.find(')')
            if end < 0:
                return []
            key = body[1:end]
            body = body[end + 1:]
            mapping = True
        else:
            positional = True
        if mapping and positional:
            return []
        while body and body[0] in '0# +-':
            body = body[1:]
        if body.startswith('*'):
            if mapping:
                return []
            slots.append(('width', None, ''))
            body = body[1:]
        else:
            while body and body[0].isdigit():
                body = body[1:]
        if body.startswith('.'):
            body = body[1:]
            if body.startswith('*'):
                if mapping:
                    return []
                slots.append(('prec', None, ''))
                body = body[1:]
            else:
                while body and body[0].isdigit():
                    body = body[1:]
        if key is not None:
            slots.append(('map', key, spec))
        else:
            slots.append(('value', None, spec))
    if mapping:
        table = _deterministic_mapping(node.right)
        if table is None:
            return []
        chosen = []  # type: List[ast.AST]
        for kind, key, spec in slots:
            if kind == 'map' and key in table:
                chosen.append(_limit_percent_value(table[key], spec))
        return chosen
    args = _sequence_literal(node.right)
    if args is None:
        args = [node.right]
    cursor = 0
    values = []  # type: List[ast.AST]
    held = None  # type: Optional[int]
    dynamic_prec = False
    for kind, _key, spec in slots:
        if cursor >= len(args):
            break
        if kind == 'width':
            cursor += 1
            continue
        if kind == 'prec':
            arg = args[cursor]
            cursor += 1
            number = _static_int(arg)
            if number is None:
                held = None
                dynamic_prec = True
            else:
                held = number
                dynamic_prec = False
            continue
        if dynamic_prec:
            values.append(args[cursor])
        else:
            values.append(_limit_percent_value(args[cursor], spec, held))
        held = None
        dynamic_prec = False
        cursor += 1
    return values


def _format_field_steps(field: str) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
    """The argument name and each `.attr` or `[index]` step, or None.

    An empty argument name is automatic numbering (`{}`).
    """
    if field is None:
        return None
    match = re.match(r'\A([^.\[]*)(.*)\Z', field)
    if match is None:
        return None
    arg = match.group(1)
    rest = match.group(2)
    steps = []  # type: List[Tuple[str, str]]
    position = 0
    for step in re.finditer(r'\.([A-Za-z_][A-Za-z0-9_]*)|\[([^\[\]]*)\]', rest):
        if step.start() != position:
            return None
        if step.group(1) is not None:
            steps.append(('attr', step.group(1)))
        else:
            steps.append(('item', step.group(2)))
        position = step.end()
    if position != len(rest):
        return None
    return arg, steps


def _static_item(node: ast.AST, key: str, tables=None) -> Optional[ast.AST]:
    """One static subscript, or None when the container or key is not static.

    `tables` stores each dict literal for this format call. Repeated fields
    then read one mapping instead of rebuilding it for every field.
    """
    if isinstance(node, ast.Constant) and type(node.value) in (str, bytes):
        index = _bounded_index(key, len(node.value))
        if index is not None:
            return ast.Constant(value=node.value[index])
        return None
    if tables is None:
        table = _deterministic_mapping(node)
    else:
        marker = id(node)
        if marker not in tables:
            tables[marker] = _deterministic_mapping(node)
        table = tables[marker]
    if table is not None:
        # str.format parses a digit-only index as an int. [0] reads key 0,
        # not the string "0". [-1] stays the string "-1" for a dict.
        if key.isascii() and key.isdigit():
            try:
                number = int(key.lstrip('0') or '0')
            except ValueError:
                return None
            if number in table:
                return table[number]
            return None
        if key in table:
            return table[key]
        return None
    sequence = _sequence_literal(node)
    if sequence is not None:
        index = _bounded_index(key, len(sequence))
        if index is not None:
            return sequence[index]
    return None


def _compose_format_spec(spec: str, lookup, depth: int = 0) -> Optional[str]:
    """Replace nested fields in a format spec when each field is static.

    `lookup(field)` returns that field's static Python value, or `_MISSING`.
    It still consumes an automatic field number when the field is empty.
    None when any field is not static or exceeds the bounded width cap.
    The depth cap keeps a deep spec off the call stack.
    """
    if not spec or "{" not in spec:
        return spec
    if depth > 8:
        return None
    try:
        parsed = list(string.Formatter().parse(spec))
    except ValueError:
        return None
    parts = []  # type: List[str]
    complete = True
    for literal, field, nested, conversion in parsed:
        parts.append(literal)
        if field is None:
            continue
        value = lookup(field)
        nested_text = ""
        if nested:
            nested_text = _compose_format_spec(nested, lookup, depth + 1)
        if value is _MISSING or nested_text is None:
            complete = False
            continue
        if conversion == "r":
            value = repr(value)
        elif conversion == "a":
            value = ascii(value)
        elif conversion == "s":
            value = str(value)
        elif conversion is not None:
            complete = False
            continue
        formatter = _BoundedFormatter()
        try:
            text = formatter.format_field(value, nested_text)
        except (ValueError, TypeError, OverflowError, RecursionError):
            complete = False
            continue
        if type(text) is not str or formatter.longer:
            complete = False
            continue
        parts.append(text)
    if not complete:
        return None
    return "".join(parts)


def _static_positional_args(call_args: List[ast.AST]) -> List[ast.AST]:
    """Positional call arguments up to the first non-literal starred unpack."""
    args = []  # type: List[ast.AST]
    for arg in call_args:
        if isinstance(arg, ast.Starred):
            seq = _sequence_literal(arg.value)
            if seq is None:
                break
            args.extend(seq)
        else:
            args.append(arg)
    return args


def _format_selected_values(node: ast.Call) -> List[ast.AST]:
    """Values a str.format() call writes when the field can be resolved.

    The object the field selects is written. A star in the field name, and a
    nested field that only fills a format spec, is not that object. An
    attribute and a non-literal container stay unresolved. A static conversion
    and format spec run before the value is queued, so `"{:.0s}".format("*")`
    writes nothing and `"{:.1s}".format("safe*")` writes "s".
    """
    template = node.func.value
    if not isinstance(template, ast.Constant) or type(template.value) is not str:
        return []
    try:
        parsed = list(string.Formatter().parse(template.value))
    except ValueError:
        return []
    args = _static_positional_args(node.args)
    kwargs = {}  # type: dict
    for keyword in node.keywords:
        if keyword.arg is None:
            table = _deterministic_mapping(keyword.value)
            if table is None:
                continue
            for key, value in table.items():
                if type(key) is str:
                    kwargs[key] = value
        else:
            kwargs[keyword.arg] = keyword.value
    auto = None  # type: Optional[bool]
    conflict = False
    next_index = 0
    tables = {}  # type: dict
    values = []  # type: List[ast.AST]

    def lookup(field_name: str):
        """Static value of one nested spec field. Consumes an automatic index."""
        nonlocal auto, conflict, next_index
        found = _format_field_steps(field_name)
        if found is None:
            return _MISSING
        field_arg, field_steps = found
        if field_arg == '':
            if auto is False:
                conflict = True
                return _MISSING
            auto = True
            if next_index >= len(args):
                return _MISSING
            selected = args[next_index]  # type: Optional[ast.AST]
            next_index += 1
        elif re.fullmatch(r'[0-9]+', field_arg):
            if auto is True:
                conflict = True
                return _MISSING
            auto = False
            index = _bounded_index(field_arg, len(args))
            selected = args[index] if index is not None else None
        else:
            selected = kwargs.get(field_arg)
        if selected is None:
            return _MISSING
        for step_kind, step_text in field_steps:
            if step_kind == 'attr':
                return _MISSING
            selected = _static_item(selected, step_text, tables)
            if selected is None:
                return _MISSING
        return _format_argument(selected)

    for _literal, field, spec, conversion in parsed:
        if field is None:
            continue
        split = _format_field_steps(field)
        if split is None:
            continue
        arg, steps = split
        # "{}" , "{.name}" and "{[0]}" number the argument automatically.
        # Named fields may be mixed freely with either automatic or numeric fields.
        if arg == '':
            if auto is False:
                return []
            auto = True
            if next_index >= len(args):
                current = None  # type: Optional[ast.AST]
            else:
                current = args[next_index]
                next_index += 1
        elif re.fullmatch(r'[0-9]+', arg):
            if auto is True:
                return []
            auto = False
            index = _bounded_index(arg, len(args))
            current = args[index] if index is not None else None
        else:
            current = kwargs.get(arg)
        if current is not None:
            for kind, text in steps:
                if kind == 'attr':
                    current = None
                    break
                current = _static_item(current, text, tables)
                if current is None:
                    break
        resolved = None
        if spec and '{' in spec:
            # "{0:{1}}".format("x", "*<2", name) still writes "x*" when name
            # is dynamic. Resolve static nested specs and keep later automatic
            # indexes aligned even when `current` is dynamic or unresolved.
            resolved = _compose_format_spec(spec, lookup)
            if conflict:
                return []
        if current is None:
            continue
        if resolved is not None and _format_argument(current) is not _MISSING:
            spec = resolved
        values.append(_limit_format_value(current, spec, conversion))
    return values


# A value this fold cannot build. The caller then keeps the piece-wise walk.
_MISSING = object()

# A static width above this is not built. The scanner only needs to know
# whether the result contains "*" or is exactly "*". 1024 is wider than an
# origin and far below a width that can exhaust memory.
_MAX_STATIC_FORMAT_WIDTH = 1024

# Same conversions as _PERCENT_SPEC, split so a huge width can be removed
# before Python builds the padded string.
_PERCENT_PARTS = re.compile(
    r'%(?P<key>\([^()]*\))?(?P<flags>[0# +\-]*)(?P<width>\*|\d+)?'
    r'(?P<prec>\.(?:\*|\d+)?)?(?P<length>[hlL])?(?P<type>[diouxXeEfFgGcrsa%])')


def _same_star_text(core: str, star_fill: bool) -> str:
    """Short text with the same star facts as a wider padded result.

    The real text is longer than `core`. It contains `*` when `core` does,
    or when the padding character is `*`. It is not exactly `*`.
    """
    if star_fill and '*' not in core:
        if not core:
            return '**'
        return core + '*'
    if core == '*':
        return '**'
    return core


def _format_width_span(spec: str) -> Tuple[str, Optional[int], int, int]:
    """Return fill, width, and the width span in a resolved format spec.

    The span is empty when the spec has no static width. A `*` fill is the
    character before an align sign. The zero flag is not a star.
    """
    fill = ' '
    index = 0
    if spec and len(spec) >= 2 and spec[1] in _FORMAT_ALIGN:
        fill = spec[0]
        index = 2
    elif spec and spec[0] in _FORMAT_ALIGN:
        index = 1
    if index < len(spec) and spec[index] in '+- ':
        index += 1
    if index < len(spec) and spec[index] == 'z':
        index += 1
    if index < len(spec) and spec[index] == '#':
        index += 1
    if (index < len(spec) and spec[index] == '0'
            and index + 1 < len(spec) and spec[index + 1].isascii() and spec[index + 1].isdigit()):
        if fill == ' ':
            fill = '0'
        index += 1
    start = index
    while index < len(spec) and spec[index].isascii() and spec[index].isdigit():
        index += 1
    if index == start:
        return fill, None, start, start
    return fill, int(spec[start:index].lstrip('0') or '0'), start, index


def _strip_format_width(spec: str) -> str:
    """The spec with its static width removed. Precision and type stay."""
    _fill, width, start, end = _format_width_span(spec)
    if width is None:
        return spec
    return spec[:start] + spec[end:]


def _format_precision(spec: str) -> Tuple[Optional[int], str]:
    """Static precision and the type that follows it.

    The type is the remainder of the spec. Precision is None when the spec
    has no dot, or the dot has no digits.
    """
    _fill, _width, _start, end = _format_width_span(spec)
    index = end
    if index < len(spec) and spec[index] in ',_':
        index += 1
    if index >= len(spec) or spec[index] != '.':
        return None, spec[index:]
    index += 1
    start = index
    while index < len(spec) and spec[index].isascii() and spec[index].isdigit():
        index += 1
    if index == start:
        return None, spec[index:]
    return int(spec[start:index].lstrip('0') or '0'), spec[index:]


def _set_precision(spec: str, precision: int) -> str:
    """The spec with its static precision digits replaced."""
    _fill, _width, _start, end = _format_width_span(spec)
    index = end
    if index < len(spec) and spec[index] in ',_':
        index += 1
    if index >= len(spec) or spec[index] != '.':
        return spec
    index += 1
    start = index
    while index < len(spec) and spec[index].isascii() and spec[index].isdigit():
        index += 1
    if index == start:
        return spec
    return spec[:start] + str(precision) + spec[index:]


def _is_real_number(value: object) -> bool:
    """True for int, float, and bool (which formats numerically for f/e/g/%)."""
    return isinstance(value, (int, float))


def _format_has_alt(spec: str) -> bool:
    """True when a resolved format spec sets the `#` alternate-form flag."""
    index = 0
    if spec and len(spec) >= 2 and spec[1] in _FORMAT_ALIGN:
        index = 2
    elif spec and spec[0] in _FORMAT_ALIGN:
        index = 1
    if index < len(spec) and spec[index] in '+- ':
        index += 1
    if index < len(spec) and spec[index] == 'z':
        index += 1
    return index < len(spec) and spec[index] == '#'


def _presentation_length(value: object, spec: str) -> Optional[int]:
    """Length of a numeric presentation with precision, without building a long one.

    Handles `f`, `F`, `e`, `E`, `%`, and alternate-form `#g`, `#G`, and
    default float `#` specs where trailing zeros are kept. None otherwise.
    """
    if not _is_real_number(value):
        return None
    number = float(value)
    index = 0
    if spec and len(spec) >= 2 and spec[1] in _FORMAT_ALIGN:
        index = 2
    elif spec and spec[0] in _FORMAT_ALIGN:
        index = 1
    sign = ''
    if index < len(spec) and spec[index] in '+- ':
        sign = spec[index]
    alt = False
    coerce_zero = False
    cursor = index
    if cursor < len(spec) and spec[cursor] in '+- ':
        cursor += 1
    if cursor < len(spec) and spec[cursor] == 'z':
        coerce_zero = True
        cursor += 1
    if cursor < len(spec) and spec[cursor] == '#':
        alt = True
    _fill, _width, _start, end = _format_width_span(spec)
    grouping = end < len(spec) and spec[end] in ',_'
    precision, type_char = _format_precision(spec)
    if precision is None:
        return None
    type0 = type_char[:1] if type_char else ''
    upper = type0 in ('F', 'E', 'G')
    if type0 == '%':
        number = number * 100.0
        type0 = 'f'
        percent = True
    else:
        percent = False
    general_alt = alt and (type_char in ('g', 'G') or (type_char == '' and type(value) is float))
    if type0 not in ('f', 'F', 'e', 'E') and not general_alt:
        return None
    special = _special_number_length(number, sign, upper)
    if special is not None:
        return special + (1 if percent else 0)
    negative = number < 0.0 or (not coerce_zero and number == 0.0 and format(number, 'f').startswith('-'))
    if general_alt:
        sig_digits = max(precision, 1)
        if number == 0.0:
            exp_str = '+00'
            exp = 0
        else:
            probe_prec = min(sig_digits - 1, 800)
            probe = format(abs(number), '.' + str(probe_prec) + 'e')
            exp_str = probe.split('e', 1)[1]
            exp = int(exp_str)
        fixed_limit = sig_digits - 1 if type_char == '' else sig_digits
        if -4 <= exp < fixed_limit:
            if exp >= 0:
                body = sig_digits + 1
                if grouping and exp >= 3:
                    body += exp // 3
            else:
                body = sig_digits + 1 - exp
        else:
            body = sig_digits + 1 + 1 + len(exp_str)
    elif type0 in ('e', 'E'):
        probe_prec = min(precision, 800)
        probe = format(abs(number), '.' + str(probe_prec) + 'e')
        exponent = probe.split('e', 1)[1]
        mantissa = 1 + ((1 + precision) if precision else (1 if alt else 0))
        body = mantissa + 1 + len(exponent)
    else:
        probe_prec = precision if precision <= 800 else 800
        text = format(abs(number), '.' + str(probe_prec) + 'f')
        int_part, _dot, _frac = text.partition('.')
        if precision > 800:
            body = len(int_part) + 1 + precision
        else:
            body = len(text)
        if precision == 0 and alt:
            body += 1
        if grouping and len(int_part) > 1:
            body += (len(int_part) - 1) // 3
    if negative or sign in ('+', ' '):
        body += 1
    if percent:
        body += 1
    return body


def _special_number_length(number: float, sign: str, upper: bool) -> Optional[int]:
    """Length of nan or inf, or None when the number is finite."""
    if number != number:
        body = 'NAN' if upper else 'nan'
        return len(body) + (1 if sign in ('+', ' ') else 0)
    if number == float('inf') or number == float('-inf'):
        body = 'INF' if upper else 'inf'
        if number < 0 or sign in ('+', ' '):
            return len(body) + 1
        return len(body)
    return None


class _BoundedFormatter(string.Formatter):
    """Format like str.format, without building a static pad past the cap.

    `longer` is true when the real text is wider than the text returned.
    `star_fill` is true when that pad character is `*`. A fixed precision
    above the cap is not built either.
    """

    def __init__(self) -> None:
        self.longer = False
        self.star_fill = False

    def format_field(self, value: object, format_spec: str) -> object:
        fill, width, _start, _end = _format_width_span(format_spec)
        precision, type_char = _format_precision(format_spec)
        type0 = type_char[:1] if type_char else ''
        safe = format_spec
        general_float = type_char in ('g', 'G') or (type_char == '' and type(value) is float)
        alt_general = general_float and _format_has_alt(format_spec)
        if (precision is not None and precision > _MAX_STATIC_FORMAT_WIDTH
                and general_float and not alt_general and _is_real_number(value)):
            # A float has fewer than 768 exact significant digits, so this cap
            # does not change non-alternate g text. The huge precision is not built.
            safe = _set_precision(safe, _MAX_STATIC_FORMAT_WIDTH)
        huge_fixed = (
            precision is not None and precision > _MAX_STATIC_FORMAT_WIDTH
            and (type0 in ('f', 'F', 'e', 'E', '%') or alt_general) and _is_real_number(value))
        if huge_fixed:
            safe = _set_precision(safe, 6)
            if width is not None:
                safe = _strip_format_width(safe)
        elif width is not None and width > _MAX_STATIC_FORMAT_WIDTH:
            safe = _strip_format_width(safe)
        if safe == format_spec:
            return super().format_field(value, format_spec)
        piece = super().format_field(value, safe)
        if type(piece) is not str:
            return piece
        if huge_fixed:
            core = _presentation_length(value, format_spec)
            if width is not None and core is not None and width > core:
                self.longer = True
                if fill == '*':
                    self.star_fill = True
            return piece
        if width is not None and width > len(piece):
            self.longer = True
            if fill == '*':
                self.star_fill = True
        return piece


def _percent_cap(template: str, operand: object) -> Tuple[bool, Optional[str]]:
    """Format a %-operation whose static width or precision exceeds the cap.

    The first result is false when every width and numeric precision is
    small enough to format directly. Otherwise the second result is short
    text with the same star facts, or None when the operation fails.
    A numeric precision writes digits, not `*`.
    """
    values = list(operand) if isinstance(operand, tuple) else None
    cursor = 0
    position = 0
    pieces = []  # type: List[str]
    saw_wide = False
    while True:
        index = template.find('%', position)
        if index < 0:
            pieces.append(template[position:])
            break
        pieces.append(template[position:index])
        match = _PERCENT_PARTS.match(template, index)
        if match is None:
            return (saw_wide, None)
        position = match.end()
        if match.group(0) == '%%':
            pieces.append('%%')
            continue
        width = match.group('width')
        width_text = width or ''
        if width and width.isascii() and width.isdigit() and _decimal_exceeds(width, _MAX_STATIC_FORMAT_WIDTH):
            saw_wide = True
            width_text = ''
        elif width == '*':
            if values is None or cursor >= len(values):
                return (saw_wide, None)
            raw = values[cursor]
            if type(raw) is int and abs(raw) > _MAX_STATIC_FORMAT_WIDTH:
                saw_wide = True
                values[cursor] = 0
            cursor += 1
        prec = match.group('prec') or ''
        prec_text = prec
        type_char = match.group('type')
        numeric = type_char in 'diouxXeEfFgG'
        if prec == '.*' and values is not None:
            if cursor < len(values):
                raw = values[cursor]
                if type(raw) is int and raw > _MAX_STATIC_FORMAT_WIDTH and numeric:
                    saw_wide = True
                    values[cursor] = 6 if type_char in 'eEfFgG' else 0
            cursor += 1
        elif (prec.startswith('.') and prec[1:].isascii() and prec[1:].isdigit() and numeric
              and _decimal_exceeds(prec[1:], _MAX_STATIC_FORMAT_WIDTH)):
            saw_wide = True
            prec_text = '.6' if type_char in 'eEfFgG' else '.0'
        if values is not None and not match.group('key'):
            cursor += 1
        pieces.append(
            '%' + (match.group('key') or '') + (match.group('flags') or '')
            + width_text + prec_text + (match.group('length') or '') + type_char)
    if not saw_wide:
        return (False, None)
    safe = ''.join(pieces)
    try:
        if isinstance(operand, tuple):
            rendered = safe % tuple(values)
        else:
            rendered = safe % operand
    except (TypeError, ValueError, OverflowError, KeyError, IndexError, RecursionError):
        return (True, None)
    if type(rendered) is not str:
        return (True, None)
    return (True, _same_star_text(rendered, False))


def _format_argument(node: ast.AST, depth: int = 0):
    """A Python value for one fully static operand, or `_MISSING`.

    A list stays a list, so `"%s" % ["*"]` has one operand. A tuple stays a
    tuple. A dict is a mapping. A unary minus of an integer is that integer.
    """
    if depth > 32:
        return _MISSING
    number = _static_int(node)
    if number is not None:
        return number
    real = _static_float(node)
    if real is not None:
        return real
    if isinstance(node, ast.Constant):
        if type(node.value) in (str, bytes, float, bool, type(None)):
            return node.value
        return _MISSING
    if isinstance(node, ast.Dict):
        table = _mapping_literal(node)
        if table is None:
            return _MISSING
        built = {}  # type: dict
        for key, value in table.items():
            got = _format_argument(value, depth + 1)
            if got is _MISSING:
                return _MISSING
            built[key] = got
        return built
    if isinstance(node, (ast.List, ast.Tuple)):
        if any(isinstance(item, ast.Starred) for item in node.elts):
            return _MISSING
        items = []  # type: list
        for item in node.elts:
            got = _format_argument(item, depth + 1)
            if got is _MISSING:
                return _MISSING
            items.append(got)
        if isinstance(node, ast.Tuple):
            return tuple(items)
        return items
    return _MISSING


def _percent_used_dict(template: str, right: ast.Dict) -> Optional[dict]:
    """Build a static mapping containing only keys referenced by `template`.

    Returns None when any conversion is unkeyed, uses `*` width/precision, is
    malformed, or references a key whose value is not statically known.
    """
    keys = []  # type: List[str]
    pos = 0
    while True:
        index = template.find('%', pos)
        if index < 0:
            break
        match = _PERCENT_PARTS.match(template, index)
        if match is None:
            return None
        pos = match.end()
        if match.group('type') == '%':
            continue
        raw_key = match.group('key')
        if raw_key is None:
            return None
        if match.group('width') == '*' or match.group('prec') == '.*':
            return None
        keys.append(raw_key[1:-1])
    table = _deterministic_mapping(right)
    if table is None:
        return None
    needed = {}  # type: dict
    for key in keys:
        if key in needed:
            continue
        if key not in table:
            return None
        got = _format_argument(table[key])
        if got is _MISSING:
            return None
        needed[key] = got
    return needed


def _percent_rendered(node: ast.BinOp) -> Optional[str]:
    """The string a static %-operation writes, or None.

    A tuple on the right is unpacked. Any other operand, including a list,
    is one value. Unused keys in a mapping literal do not prevent static
    evaluation when all referenced keys are statically known.
    A static width above the cap is not built. The result still says whether
    the real text contains `*` or is exactly `*`.
    """
    template = node.left
    if not isinstance(template, ast.Constant) or type(template.value) is not str:
        return None
    right = node.right
    if isinstance(right, ast.Tuple) and not any(isinstance(item, ast.Starred) for item in right.elts):
        items = []  # type: list
        for item in right.elts:
            got = _format_argument(item)
            if got is _MISSING:
                return None
            items.append(got)
        operand = tuple(items)  # type: object
    else:
        operand = _format_argument(right)
        if operand is _MISSING:
            if isinstance(right, ast.Dict):
                operand = _percent_used_dict(template.value, right)
                if operand is None:
                    return None
            else:
                return None
    capped, bounded = _percent_cap(template.value, operand)
    if capped:
        return bounded
    try:
        rendered = template.value % operand
    except (TypeError, ValueError, OverflowError, KeyError, IndexError, RecursionError):
        return None
    if type(rendered) is not str:
        return None
    return rendered


def _format_rendered(node: ast.Call) -> Optional[str]:
    """The string a statically resolvable str.format() call writes, or None.

    Resolves only the arguments and container entries referenced by the
    template (including nested format specs), so unused dynamic arguments
    still allow exact evaluation (including for collection elements).
    A static width above the cap is not built. The result still says whether
    the real text contains `*` or is exactly `*`.
    """
    template = node.func.value
    if not isinstance(template, ast.Constant) or type(template.value) is not str:
        return None
    try:
        parsed = list(string.Formatter().parse(template.value))
    except ValueError:
        return None
    args = _static_positional_args(node.args)
    kwargs = {}  # type: dict
    for keyword in node.keywords:
        if keyword.arg is None:
            if isinstance(keyword.value, (ast.Constant, ast.List, ast.Tuple, ast.Set)):
                return None
            table = _deterministic_mapping(keyword.value)
            if table is None:
                continue
            for key, value in table.items():
                if type(key) is not str or key in kwargs:
                    return None
                kwargs[key] = value
        else:
            if keyword.arg in kwargs:
                return None
            kwargs[keyword.arg] = keyword.value
    auto = None  # type: Optional[bool]
    next_index = 0
    tables = {}  # type: dict

    def resolve_field(field_name: str):
        nonlocal auto, next_index
        found = _format_field_steps(field_name)
        if found is None:
            return _MISSING
        field_arg, field_steps = found
        if field_arg == '':
            if auto is False:
                return _MISSING
            auto = True
            if next_index >= len(args):
                return _MISSING
            current = args[next_index]  # type: Optional[ast.AST]
            next_index += 1
        elif re.fullmatch(r'[0-9]+', field_arg):
            if auto is True:
                return _MISSING
            auto = False
            index = _bounded_index(field_arg, len(args))
            if index is None:
                return _MISSING
            current = args[index]
        else:
            current = kwargs.get(field_arg)
            if current is None:
                return _MISSING
        for step_idx, (step_kind, step_text) in enumerate(field_steps):
            if step_kind == 'attr':
                value = _format_argument(current)
                if value is _MISSING:
                    return _MISSING
                for rem_kind, rem_text in field_steps[step_idx:]:
                    try:
                        if rem_kind == 'attr':
                            value = getattr(value, rem_text)
                        else:
                            if rem_text.isascii() and rem_text.isdigit():
                                idx_key = int(rem_text.lstrip('0') or '0')
                            else:
                                idx_key = rem_text
                            value = value[idx_key]
                    except (AttributeError, KeyError, IndexError, TypeError, ValueError):
                        return _MISSING
                return value
            current = _static_item(current, step_text, tables)
            if current is None:
                return _MISSING
        return _format_argument(current)

    parts = []  # type: List[str]
    longer = False
    star_fill = False
    for literal, field, spec, conversion in parsed:
        parts.append(literal)
        if field is None:
            continue
        value = resolve_field(field)
        if value is _MISSING:
            return None
        resolved_spec = spec or ''
        if resolved_spec and '{' in resolved_spec:
            composed = _compose_format_spec(resolved_spec, resolve_field)
            if composed is None:
                return None
            resolved_spec = composed
        if conversion == 'r':
            value = repr(value)
        elif conversion == 'a':
            value = ascii(value)
        elif conversion == 's':
            value = str(value)
        elif conversion is not None:
            return None
        formatter = _BoundedFormatter()
        try:
            text = formatter.format_field(value, resolved_spec)
        except (TypeError, ValueError, OverflowError, KeyError, IndexError, RecursionError):
            return None
        if type(text) is not str:
            return None
        if formatter.longer:
            longer = True
            if formatter.star_fill:
                star_fill = True
        parts.append(text)
    rendered = ''.join(parts)
    if longer:
        return _same_star_text(rendered, star_fill)
    return rendered


def _limit_format_value(node: ast.AST, spec: Optional[str], conversion: Optional[str]) -> ast.AST:
    """The text a static format field writes, when that text is static.

    The conversion runs first. The format spec then formats that value.
    `"{:.0s}".format("*")` is empty. `"{:.1s}".format("safe*")` is "s".
    `"{!r:.1}".format("*")` is "'". `"{0:c}".format(42)` is "*".
    A spec that does not apply leaves the converted text when a string
    value exists, or the original node otherwise.
    """
    value = _format_argument(node)
    if value is _MISSING:
        return node
    if conversion == 'r':
        converted = repr(value)  # type: object
    elif conversion == 'a':
        converted = ascii(value)
    elif conversion == 's':
        converted = str(value)
    elif conversion is None:
        converted = value
    else:
        return node
    formatter = _BoundedFormatter()
    try:
        limited = formatter.format_field(converted, spec or '')
    except (ValueError, TypeError, OverflowError, RecursionError):
        if type(converted) is str:
            if isinstance(node, ast.Constant) and type(node.value) is str and converted == node.value:
                return node
            return ast.Constant(value=converted)
        return node
    if type(limited) is not str:
        return node
    if formatter.longer:
        limited = _same_star_text(limited, formatter.star_fill)
    return ast.Constant(value=limited)


def _template_output(template: ast.AST, literal_text) -> ast.AST:
    """Replace a constant formatting template with the text it emits, so a
    "*" that the formatting consumes (%*s, {0[*]}) is not followed. Keep the
    raw template when it is not a constant string or does not parse."""
    if isinstance(template, ast.Constant) and isinstance(template.value, str):
        text = literal_text(template.value)
        if text is not None:
            return ast.Constant(value=text)
    return template


def wildcard_origin_line(line: str, js: bool = False) -> bool:
    assignments = list(bounded_name_matches(r'(?P<name>allow_origins)[ \t]*=', line, js))
    for index, assignment in enumerate(assignments):
        end = assignments[index + 1].start() if index + 1 < len(assignments) else len(line)
        if wildcard_origin_expression(line[assignment.end():end], js):
            return True
    return False


def wildcard_origin_expression(source: str, js: bool) -> bool:
    # Stop at a delimiter outside strings and brackets. This is linear in line size.
    depth = 0
    quote = ''
    escaped = False
    for i, char in enumerate(source):
        if quote:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == quote:
                quote = ''
        elif char in "\"'":
            quote = char
        elif char in '[({':
            depth += 1
        elif char in '])}':
            if depth == 0:
                source = source[:i]
                break
            depth -= 1
        elif depth == 0 and char in ',;':
            source = source[:i]
            break
    if js:
        # Masked JS string literals are single @ tokens; translate common
        # fallback operators before parsing this bounded expression.
        source = source.replace('@', '\"masked\"').replace('||', ' or ').replace('&&', ' and ').replace('??', ' or ')
    try:
        return wildcard_origin_value(ast.parse(source.strip(), mode='eval').body)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # Keep obvious wildcard elements when the source expression uses syntax
        # outside Python, including JavaScript ternaries and TS assertions.
        return bool(re.search(r'''(?:\[|,)[ \t]*(["'])\*\1[ \t]*(?:,|\])''', source) or
                    re.fullmatch(r'''[ \t]*(["'])[^"'\\]*\*[^"'\\]*\1[ \t]*''', source))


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
    if text.startswith('#!'):
        # JavaScript hashbangs are comments only at the start of a source file.
        while i < len(text) and text[i] not in '\r\n\u2028\u2029':
            result[i] = ' '
            i += 1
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
                if literal_spans is not None and quote_start is not None and quote in ("'", '"', '`'):
                    literal_spans.append((quote_start, i + 1))
                state = 'code'
        i += 1
    return ''.join(result)


def python_code_only(text: str, literal_spans: Optional[List[tuple]] = None) -> str:
    """Mask comments and ordinary strings, but keep uncertain f-strings raw."""
    result = list(text)
    # Tokenize universal newlines, then map each row back to the original
    # source offset. This preserves CRLF after explicit line continuations.
    normalized = text.replace('\r\n', '\n').replace('\r', '\n')
    starts = [0] + [match.end() for match in re.finditer(r'\r\n|\r|\n', text)]
    try:
        fstring_depth = 0
        fstring_start = None  # type: Optional[tuple]
        fstring_constant = False
        for token in tokenize.generate_tokens(io.StringIO(normalized).readline):
            if token.type == getattr(tokenize, 'FSTRING_START', -1):
                if not fstring_depth:
                    fstring_start, fstring_constant = token.start, True
                else:
                    fstring_constant = False
                fstring_depth += 1
                continue
            if token.type == getattr(tokenize, 'FSTRING_END', -1):
                fstring_depth -= 1
                if fstring_depth or not fstring_constant or fstring_start is None:
                    continue
                # Python 3.12+: an f-string with no replacement field, such
                # as f"0.0.0.0", is a constant; read it as a plain literal.
                token = tokenize.TokenInfo(tokenize.STRING, '', fstring_start, token.end, token.line)
            elif fstring_depth:
                if token.type != getattr(tokenize, 'FSTRING_MIDDLE', -1) or '{' in token.string or '}' in token.string:
                    fstring_constant = False
                continue
            if token.type == tokenize.ERRORTOKEN and not token.string.isspace():
                if literal_spans is not None:
                    literal_spans.clear()
                return text
            if token.type not in (tokenize.STRING, tokenize.COMMENT):
                continue
            start = starts[token.start[0] - 1] + token.start[1]
            end = starts[token.end[0] - 1] + token.end[1]
            source = text[start:end].replace('\r\n', '\n').replace('\r', '\n')
            if token.type == tokenize.STRING:
                prefix = re.match(r"(?i)[rubf]*", source).group(0)
                if 'f' in prefix.lower():
                    # An f-string with a replacement field stays raw. One
                    # without braces is a constant, like the plain literal.
                    if '{' in source or '}' in source:
                        continue
                    source = prefix.replace('f', '').replace('F', '') + source[len(prefix):]
            if token.type == tokenize.STRING and literal_spans is not None:
                try:
                    value = ast.literal_eval(source)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    value = None
                literal_spans.append((start, end, value))
            for i in range(start, end):
                if text[i] not in '\r\n':
                    result[i] = ' '
    except (tokenize.TokenError, IndentationError, SyntaxError):
        if literal_spans is not None:
            literal_spans.clear()
        return text
    return ''.join(result)


def js_listen_defaults(line: str, original: Optional[str] = None) -> tuple:
    """Detect simple Node listen overloads; return (wildcard, uncertain)."""
    wildcard = uncertain = False
    recognized = set()  # type: set
    pattern = LISTEN_REF + r'[ \t]*\([ \t]*(?P<port>[A-Za-z_$][A-Za-z0-9_.$]*|[0-9]+|["\'][0-9]+["\'])[ \t]*(?P<next>\)|,)'
    for match in re.finditer(pattern, line):
        recognized.add(match.start())
        port = match.group('port')
        # Quoted digit strings are TCP ports, not IPC paths: Node's net module
        # treats a string as a pipe name only when Number(value) >= 0 fails,
        # so listen("3000") binds TCP port 3000 on every interface.
        numeric = bool(re.fullmatch(r'[0-9]+|["\'][0-9]+["\']', port))
        if not numeric:
            uncertain = True  # A variable may hold an options object or IPC path.
        omitted = match.group('next') == ')'
        if not omitted:
            rest = line[match.end():]
            omitted = bool(re.match(r'[ \t]*(?:null|undefined|[0-9]+)[ \t]*[,)]', rest)
                           or re.match(r'[ \t]*(?:(?:async[ \t]+)?function\b|(?:async[ \t]+)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)[ \t]*=>)', rest))
            if not omitted:
                if re.match(r"[ \t]*(?:''|\"\")[ \t]*[,)]", rest):
                    if numeric:
                        wildcard = True
                    else:
                        uncertain = True
                elif numeric and re.match(r'[ \t]*' + BIND + r'[ \t]*[,)]', rest):
                    wildcard = True
                elif not re.match(r'[ \t]*' + LOCAL + r'[ \t]*[,)]', rest):
                    uncertain = True  # An expression may be a callback or host.
        if omitted:
            if numeric:
                wildcard = True
            else:
                uncertain = True  # A variable could be a TCP port or IPC path.
    # More complex port expressions and options objects need a conservative
    # fallback. Literal Unix socket paths remain outside TCP host checks.
    for call in re.finditer(LISTEN_REF + r'[ \t]*\(', line):
        if call.start() in recognized:
            continue
        tail = line[call.end():].lstrip()
        if tail.startswith('@'):
            raw_tail = (original or line)[call.end():].lstrip()
            # Only clearly path-shaped, fixed strings are known IPC paths.
            if re.match(r"[\"'](?:/|\./|\.\./)[^\"'\\]*[\"'][ \t]*[,)]", raw_tail):
                continue
            uncertain = True
            continue
        if re.match(r"[\"'](?:/|\./|\.\./)[^\"'\\]*[\"'][ \t]*[,)]", tail):
            continue
        options = re.match(r'\{([^{}]*)\}', tail)
        if options:
            if not re.match(r'[ \t]*(?:,|\))', tail[options.end():]):
                uncertain = True
                continue
            body = options.group(1)
            has_host = bool(re.search(r"(?:\bhost\b|[\"']host[\"'])[ \t]*:", body))
            has_path = bool(re.search(r"(?:\bpath\b|[\"']path[\"'])[ \t]*:", body))
            has_port = bool(re.search(r"(?:\bport\b|[\"']port[\"'])[ \t]*:", body))
            shorthand_host = bool(re.search(r'(?:^|,)[ \t]*host[ \t]*(?:,|$)', body))
            if has_port and not has_host and not has_path and not shorthand_host and '...' not in body and '[' not in body:
                wildcard = True
            elif (has_host and not shorthand_host and '...' not in body and '[' not in body
                  and len(re.findall(r"(?:\bhost\b|[\"']host[\"'])[ \t]*:", body)) == 1
                  and re.search(r"(?:\bhost\b|[\"']host[\"'])[ \t]*:[ \t]*" + LOCAL + r'[ \t]*(?:,|$)', body)):
                continue
            else:
                uncertain = True
        else:
            uncertain = True
    return wildcard, uncertain


JS_SINGLE_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', 'b': '\b', 'f': '\f', 'v': '\v'}
JS_LINE_TERMINATORS = '\r\n\u2028\u2029'


def js_string_value(body: str) -> Optional[str]:
    """Return the value of a JavaScript string or template literal body (the
    text between its quotes), or None when it cannot be decoded exactly.

    Handles \\xHH, \\uHHHH, \\u{H...}, single-character, identity and
    legacy octal escapes, and line continuations. Linear in the body size."""
    out = []  # type: List[str]
    i = 0
    n = len(body)
    while i < n:
        char = body[i]
        if char != '\\':
            out.append(char)
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = body[i + 1]
        if nxt in JS_LINE_TERMINATORS:
            # A line continuation adds nothing; \\ CR LF is one terminator.
            i += 3 if body[i + 1:i + 3] == '\r\n' else 2
            continue
        if nxt == 'x':
            digits = body[i + 2:i + 4]
            if len(digits) != 2 or not all(c in '0123456789abcdefABCDEF' for c in digits):
                return None
            out.append(chr(int(digits, 16)))
            i += 4
            continue
        if nxt == 'u':
            if body[i + 2:i + 3] == '{':
                close = body.find('}', i + 3, i + 3 + 9)
                digits = body[i + 3:close] if close >= 0 else ''
                if not digits or not all(c in '0123456789abcdefABCDEF' for c in digits) or int(digits, 16) > 0x10FFFF:
                    return None
                out.append(chr(int(digits, 16)))
                i = close + 1
                continue
            digits = body[i + 2:i + 6]
            if len(digits) != 4 or not all(c in '0123456789abcdefABCDEF' for c in digits):
                return None
            out.append(chr(int(digits, 16)))
            i += 6
            continue
        if nxt in '01234567':
            # Legacy octal (sloppy mode): up to three digits, value <= 0o377.
            j = i + 1
            limit = i + 4 if nxt in '0123' else i + 3
            while j < min(limit, n) and body[j] in '01234567':
                j += 1
            out.append(chr(int(body[i + 1:j], 8)))
            i = j
            continue
        out.append(JS_SINGLE_ESCAPES.get(nxt, nxt))
        i += 2
    return ''.join(out)


# process.env.HOST, or the equivalent bracket access process.env["HOST"],
# process.env['HOST'] or process.env[`HOST`], followed by || or ??.
PROCESS_HOST = re.compile(r'''(?<![A-Za-z0-9_$.])process[ \t]*\.[ \t]*env[ \t]*'''
                          r'''(?:\.[ \t]*HOST(?![A-Za-z0-9_$])|\[[ \t]*(?:"HOST"|'HOST'|`HOST`)[ \t]*\])'''
                          r'''[ \t]*(?:\|\||\?\?)''')
_CLOSERS = {')': '(', ']': '[', '}': '{'}


def fallback_chain_end(line: str, start: int) -> int:
    """End of the expression that starts at start: the first ",", ";",
    conditional "?" or ":" outside brackets and strings, or a closing bracket
    that the expression did not open. Parentheses, calls and nested ||/??
    chains stay inside it."""
    depth = []  # type: List[str]
    index = start
    while index < len(line):
        char = line[index]
        if char in '"\'`':
            end = index + 1
            while end < len(line) and line[end] != char:
                end += 2 if line[end] == '\\' else 1
            index = end + 1
            continue
        if char in '([{':
            depth.append(char)
        elif char in ')]}':
            if not depth or depth[-1] != _CLOSERS[char]:
                return index
            depth.pop()
        elif not depth:
            if char in ',;:':
                return index
            if char == '?':
                if line.startswith('??', index) or line.startswith('?.', index):
                    index += 2
                    continue
                return index
        index += 1
    return len(line)


def process_host_fallback(line: str) -> bool:
    """True when a wildcard literal is part of the ||/?? fallback chain of
    process.env.HOST on this line, wrapped in parentheses or not:
    process.env.HOST || (config.host || "0.0.0.0") falls back to it."""
    for match in PROCESS_HOST.finditer(line):
        if re.search(BIND, line[match.end():fallback_chain_end(line, match.end())]):
            return True
    return False


# Words before "host:" that make the colon start a type annotation.
ANNOTATION_WORDS = frozenset(('let', 'const', 'var', 'declare', 'readonly', 'public', 'private',
                              'protected', 'static', 'override', 'abstract', 'accessor'))
# A quoted key is the same member: { "host": "0.0.0.0" } and { 'HOST': '::' }.
HOST_BIND_PROPERTY = (r'''(?P<name>"host"|'host'|"HOST"|'HOST'|host|HOST)'''
                      r'[ \t]*[=:][ \t]*' + BIND)


def type_only_host_spans(code_line: str, offset: int, types: 'TypeContexts') -> List[Tuple[int, int]]:
    """Spans in one masked TypeScript line of host: "0.0.0.0" members that
    the compiler erases: a property of an interface, type alias or type
    annotation, or a parameter or variable annotation (host: "0.0.0.0"
    outside an object literal). A quoted key ("host": "0.0.0.0") in that
    same position is erased too. They create no runtime binding."""
    spans = []  # type: List[Tuple[int, int]]
    for match in bounded_name_matches(HOST_BIND_PROPERTY, code_line, True):
        colon = code_line.find(':', match.end('name'))
        if colon < 0 or '=' in code_line[match.end('name'):colon]:
            continue  # host = "0.0.0.0" is an assignment, not a type.
        start = offset + match.start()
        container = types.container(start)
        word = re.search(r'([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*$', code_line[:match.start()])
        if word and word.group(1) in ANNOTATION_WORDS:
            pass  # let host: "0.0.0.0" or a class field: the colon starts a type.
        elif container is not None and types.code[container] == '{':
            if not types.in_type(start):
                continue  # An object literal property binds at runtime.
        elif code_line[:match.start()].rstrip().endswith('?'):
            continue  # cond ? host : "0.0.0.0" is a conditional, not a type.
        # Only the annotation is erased. An initializer after it, as in
        # function start(host: "0.0.0.0" = "0.0.0.0"), is runtime code, so the
        # name stays and the annotation up to "=" is blanked.
        spans.append((colon, annotation_end(code_line, match.end())))
    return spans


def annotation_end(line: str, start: int) -> int:
    """Index of the initializer "=" after a type annotation that ends no
    earlier than start, or the end of the annotation at a ",", ";" or a
    closing bracket outside brackets and strings."""
    depth = 0
    index = start
    while index < len(line):
        char = line[index]
        if char in '"\'`':
            end = index + 1
            while end < len(line) and line[end] != char:
                end += 2 if line[end] == '\\' else 1
            index = end + 1
            continue
        if char in '([{<':
            depth += 1
        elif char in ')]}>':
            if char == '>' and index > 0 and line[index - 1] == '=':
                pass  # => of a function type.
            elif depth == 0:
                return index
            else:
                depth -= 1
        elif depth == 0 and char in ',;':
            return index
        elif depth == 0 and char == '=' and not line.startswith('==', index) and not line.startswith('=>', index):
            return index
        index += 1
    return len(line)


def _ts_keyword(text: str, index: int, word: str) -> bool:
    """True when word is a TypeScript keyword at index, not part of a name."""
    end = index + len(word)
    if not text.startswith(word, index):
        return False
    if index and (text[index - 1].isalnum() or text[index - 1] in '_$\u200c\u200d'):
        return False
    return end >= len(text) or not (text[end].isalnum() or text[end] in '_$\u200c\u200d')


def _skip_ws_and_comments_back(
    text: str, pos: int, comments: Optional[List[Tuple[int, int]]], ci: int
) -> Tuple[int, int]:
    """Step pos backwards over whitespace and any recorded JS comment spans."""
    while pos >= 0:
        if text[pos].isspace():
            pos -= 1
            continue
        if comments:
            while ci >= 0 and comments[ci][0] > pos:
                ci -= 1
            if ci >= 0 and comments[ci][0] <= pos < comments[ci][1]:
                pos = comments[ci][0] - 1
                ci -= 1
                continue
        break
    return pos, ci


def _decimal_point(
    text: str, dot: int, comments: Optional[List[Tuple[int, int]]] = None, ci: int = -1
) -> bool:
    """True when the dot is a trailing numeric decimal, not member access.

    `1. extends` is a numeric literal. `ns.extends` and `1.0.extends` are
    property names. The digit run before a member dot already contains a dot.
    """
    prev, _ = _skip_ws_and_comments_back(text, dot - 1, comments, ci)
    if prev < 0 or not text[prev].isdigit():
        return False
    while prev >= 0 and text[prev].isdigit():
        prev -= 1
    return not (prev >= 0 and text[prev] == '.')


def _extends_opens_conditional(
    text: str, index: int, comments: Optional[List[Tuple[int, int]]] = None
) -> bool:
    """True when `extends` at index opens a conditional type.

    `ns.extends` is a property name. `1. extends` is a numeric literal.
    `infer U extends string` constrains the inferred type. Only
    `T extends U ? A : B` opens a conditional.
    A property name must not swallow the following value ternary, and a
    constraint must not leave the conditional open.
    """
    if not _ts_keyword(text, index, 'extends'):
        return False
    ci = len(comments) - 1 if comments else -1
    cursor, ci = _skip_ws_and_comments_back(text, index - 1, comments, ci)
    if cursor >= 0 and text[cursor] == '.' and not _decimal_point(text, cursor, comments, ci):
        return False
    if cursor < 0 or not (text[cursor].isalnum() or text[cursor] in '_$\u200c\u200d'):
        return True
    name_end = cursor
    while name_end >= 0 and (text[name_end].isalnum() or text[name_end] in '_$\u200c\u200d'):
        name_end -= 1
    name_start = name_end + 1
    cursor, ci = _skip_ws_and_comments_back(text, name_start - 1, comments, ci)
    infer_at = cursor - len('infer') + 1
    if infer_at >= 0 and _ts_keyword(text, infer_at, 'infer') and infer_at + len('infer') - 1 == cursor:
        return False
    return True


def _bind_skip_type(text: str) -> Optional[str]:
    """Text after a TypeScript type that starts at text.

    A top-level +, -, *, /, or % ends the type, because those operators
    continue the assigned value (`as const + suffix`). Equality does too
    (`as string === suffix`). A conditional type
    (`extends ... ? ... : ...`) is part of the erased type, including a
    nested one. A `?` with no `extends` is a value ternary and ends the
    type. Returns None when the type is empty or its brackets do not balance.
    """
    closers = []  # type: List[str]
    quote = ''
    index = 0
    extends_open = 0
    conditionals = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == '\\':
                index += 2
                continue
            if char == quote:
                quote = ''
            index += 1
            continue
        if char in '"\'`':
            quote = char
            index += 1
            continue
        if text.startswith('=>', index):
            index += 2
            continue
        if char in '([{<':
            closers.append(')]}>'['([{<'.index(char)])
            index += 1
            continue
        if char in ')]}>':
            if not closers:
                if char != ')':
                    return None
                break
            if closers.pop() != char:
                return None
            index += 1
            continue
        if not closers and _extends_opens_conditional(text, index):
            extends_open += 1
            index += len('extends')
            continue
        if not closers and char == '?':
            # `T extends U ? A : B` is erased. A bare `?` is a value ternary.
            if extends_open:
                extends_open -= 1
                conditionals += 1
                index += 1
                continue
            break
        if not closers and char == ':' and conditionals:
            conditionals -= 1
            index += 1
            continue
        if not closers and (char in ',;+*/%' or text.startswith('&&', index)
                            or text.startswith('||', index) or text.startswith('??', index)
                            or text.startswith('==', index) or text.startswith('!=', index)):
            break
        if not closers and char == '-' and not text.startswith('->', index):
            break
        index += 1
    if quote or closers or not text[:index].strip():
        return None
    return text[index:]


def _bind_value_rest(line: str, end: int, js: bool) -> Optional[str]:
    """Text after the wildcard literal that ends at end.

    Erased TypeScript suffixes (`as`, `satisfies`, a non-null `!`) are
    removed. None means an assertion type could not be read.
    """
    rest = line[end:]
    if not js:
        return rest.lstrip(' \t')
    while True:
        rest = rest.lstrip(' \t')
        if rest.startswith('!') and not rest.startswith('!='):
            rest = rest[1:]
            continue
        match = _TS_ASSERTION.match(rest)
        if match is None:
            return rest
        after = _bind_skip_type(rest[match.end():])
        if after is None:
            return None
        rest = after


def bind_literal_is_complete(line: str, end: int, js: bool) -> bool:
    """True when the wildcard literal ending at end is the whole value.

    `host = "0.0.0.0".replaceAll("0", "1")` and `host = "0.0.0.0" + suffix`
    change the address, so they are not the literal. A comma, semicolon,
    closing bracket, or an erased TypeScript assertion still leaves it.
    A conditional type is erased with that assertion. Equality after the
    type (`as string === suffix`) does not.
    """
    rest = _bind_value_rest(line, end, js)
    if rest is None:
        return False
    rest = rest.lstrip(' \t')
    # classify_file keeps the line ending on the checked line.
    return (not rest) or rest[0] in ',;)]}\r\n'


def _bind_after_transparent_parens(value: str, js: bool) -> bool:
    """True when value is the wildcard literal, with wrapping parentheses.

    host = ("0.0.0.0") and host=("0.0.0.0") are the same address as
    host = "0.0.0.0". Parentheses are peeled only when they wrap that
    literal. host = ("0.0.0.0") + suffix and host = ("0.0.0.0",) are not.
    At most 64 pairs are peeled.
    """
    opened = 0
    while opened < 64:
        stripped = value.lstrip(' \t')
        if not stripped.startswith('('):
            value = stripped
            break
        value = stripped[1:]
        opened += 1
    else:
        value = value.lstrip(' \t')
    literal = re.match(BIND, value)
    if literal is None:
        return False
    rest = _bind_value_rest(value, literal.end(), js)
    if rest is None:
        return False
    closed = 0
    while closed < opened:
        rest = rest.lstrip(' \t')
        if not rest.startswith(')'):
            return False
        rest = rest[1:]
        if js:
            after = _bind_value_rest(rest, 0, js)
            if after is None:
                return False
            rest = after
        closed += 1
    rest = rest.lstrip(' \t')
    return (not rest) or rest[0] in ',;)]}\r\n'


def host_assigns_complete_bind(line: str, js: bool) -> bool:
    """True when host or HOST is set to the wildcard literal alone.

    A quoted key is the same option: {"host": "0.0.0.0"} and
    uvicorn.run(app, **{"host": "0.0.0.0"}). Transparent parentheses
    around the literal count too: host = ("0.0.0.0").
    """
    pattern = r'''(?P<name>"host"|'host'|"HOST"|'HOST'|host|HOST)[ \t]*[=:][ \t]*'''
    for match in bounded_name_matches(pattern, line, js):
        if _bind_after_transparent_parens(line[match.end():], js):
            return True
    return False


_JS_SUFFIXES = ('.js', '.ts', '.mjs', '.cjs', '.mts', '.cts')
_SOURCE_SUFFIXES = ('.py',) + _JS_SUFFIXES
_DECLARATION_SUFFIXES = ('.d.ts', '.d.mts', '.d.cts')


def declaration_file(path: str) -> bool:
    """True for TypeScript declaration output, which does not run."""
    return path.lower().endswith(_DECLARATION_SUFFIXES)


def javascript_source(path: str) -> bool:
    """True for JavaScript or TypeScript that can run. Declarations are not source."""
    lower = path.lower()
    return lower.endswith(_JS_SUFFIXES) and not declaration_file(lower)


def scanned_source(name: str) -> bool:
    """True for a file load_folder reads. Declarations are skipped."""
    lower = name.lower()
    return lower.endswith(_SOURCE_SUFFIXES) and not declaration_file(lower)


def classify_line(path: str, line_no: int, line: str) -> List[Finding]:
    findings = []  # type: List[Finding]
    js = javascript_source(path)
    if host_reference(line, js) and re.search(LOCAL_HEADER, _without_host_get_defaults(line, js)):
        findings.append(Finding(path, line_no, 'host-header-as-peer', HOST_DETAIL))
    allow = wildcard_origin_line(line, js)
    # Spaces or a masked comment may separate cors from its call parentheses.
    # cors(undefined), cors(null), cors(void 0) and cors({}) merge the defaults
    # too. Transparent parentheses do not hide that argument.
    empty = cors_closed_nullish(line, js)
    # origin: true makes the cors middleware reflect every request Origin, so
    # it permits any origin (and, unlike "*", also works with credentials).
    if allow or empty or cors_origin_star(line, js) or cors_origin_true(line, js) or cors_options_without_origin(line, js):
        findings.append(Finding(path, line_no, 'wildcard-cors', CORS_DETAIL))
    host_assign = host_assigns_complete_bind(line, js)
    default = next(bounded_name_matches(r'(?P<name>default)[ \t]*=.*' + BIND, line, js), None) and next(bounded_name_matches(r'(?P<name>host|HOST)', line, js), None)
    # os.getenv and os.environ.get return the default when HOST is unset.
    # Only that call's default argument (second positional or default=)
    # counts; an all-interfaces literal elsewhere on the line does not.
    # os must be a whole identifier: myos.environ.get(...) is unrelated.
    getenv = next(bounded_name_matches(
        r'''(?P<name>os)[ \t]*\.[ \t]*(?:getenv|environ[ \t]*\.[ \t]*get)[ \t]*\([ \t]*(?P<quote>["'])HOST(?P=quote)[ \t]*,[ \t]*'''
        r'''(?:default[ \t]*=[ \t]*)?''' + BIND + r'[ \t]*[,)]',
        line, js,
    ), None)
    # process.env.HOST || "0.0.0.0" (or ??) falls back to the wildcard when
    # HOST is unset. Only a wildcard in that fallback chain counts; another
    # all-interfaces literal elsewhere on the line does not.
    process = process_host_fallback(line)
    listen = re.search(r'''\.listen[ \t]*\([ \t]*(?:[A-Za-z_$][A-Za-z0-9_.$]*|[0-9]+|["'][0-9]+["'])[ \t]*,[ \t]*''' + BIND + r'[ \t]*[,)]', line)
    empty_listen = re.search(r'''\.listen[ \t]*\([ \t]*(?:[0-9]+|["'][0-9]+["'])[ \t]*,[ \t]*(?:""|'')[ \t]*[,)]''', line)
    if host_assign or default or getenv or process or listen or empty_listen:
        findings.append(Finding(path, line_no, 'bind-all-default', BIND_DETAIL))
    return findings


RAW_RISK_VALUE = re.compile(r'localhost(?::[0-9]+)?|127\.0\.0\.1(?::[0-9]+)?|\[::1\](?::[0-9]+)?|::1|0\.0\.0\.0|::|\*|[0-9]*')
RAW_LITERAL = re.compile(r'(["\'`])((?:[^\\\n]|\\.)*?)\1')


def normalize_raw_literal(match: 're.Match[str]') -> str:
    """Rewrite one same-line literal for the raw slash fallback.

    A constant template or an escaped spelling (such as "\\x2a") whose value
    is an exact static risk value (or the cors key "origin") becomes the
    plain double-quoted literal, padded with spaces so later columns keep
    their offsets. Any other
    literal, including one that cannot be decoded, is left unchanged."""
    quote, body = match.group(1), match.group(2)
    if quote == '`' and '${' in body:
        return match.group(0)
    value = js_string_value(body) if '\\' in body else body
    # 'origin' keeps escaped cors option keys (["ori\\x67in"]) visible, as
    # the masked scan does.
    if value is None or not (value == 'origin' or RAW_RISK_VALUE.fullmatch(value)):
        return match.group(0)
    if quote != '`' and value == body:
        return match.group(0)
    canonical = '"' + value + '"'
    return canonical + ' ' * (len(match.group(0)) - len(canonical))


# A whole bare identifier token in code, including identifier escapes.
ESCAPED_IDENT_TOKEN = re.compile(r'(?<![A-Za-z0-9_$\u200c\u200d\\])' + ESCAPED_IDENT)


def _assignment_after_colon(rest: str) -> Optional[str]:
    """Return the text after the assignment '=' that follows this annotation.

    rest starts with ':'. An '=' inside brackets or a string is part of
    the annotation. name: bool = False returns ' False'.
    name: Annotated[bool, field(default=False)] = True returns ' True'.
    No '=' outside those delimiters means this line does not assign.
    """
    if not rest.startswith(':'):
        return None
    depth = 0
    quote = ''
    triple = False
    index = 1
    size = len(rest)
    while index < size:
        char = rest[index]
        if quote:
            if triple and rest.startswith(quote * 3, index):
                quote = ''
                triple = False
                index += 3
                continue
            if not triple and char == '\\' and quote == '"':
                index += 2
                continue
            if not triple and char == quote:
                quote = ''
            index += 1
            continue
        if char in '"\'':
            if rest.startswith(char * 3, index):
                quote = char
                triple = True
                index += 3
            else:
                quote = char
                triple = False
                index += 1
            continue
        if char in '([{':
            depth += 1
        elif char in ')]}':
            if depth:
                depth -= 1
        elif char == '=' and depth == 0:
            return rest[index + 1:]
        elif char == '#' and depth == 0:
            return None
        index += 1
    return None


def _python_transport_disabled(line: str) -> bool:
    """True when this line sets enable_dns_rebinding_protection to False.

    Parentheses around False are transparent: =(False) is False.
    An annotation may sit before the equals sign: name: bool = False.
    An equals sign inside that annotation is not the assignment.
    A tuple such as (False,) is not False. At most 64 pairs are peeled.
    """
    for match in re.finditer(r'enable_dns_rebinding_protection(?![A-Za-z0-9_])', line):
        rest = line[match.end():].lstrip(' \t')
        if rest.startswith(':'):
            assigned = _assignment_after_colon(rest)
            if assigned is None:
                continue
            rest = assigned
        elif rest.startswith('='):
            rest = rest[1:]
        else:
            continue
        rest = rest.lstrip(' \t')
        opened = 0
        while opened < 64 and rest.startswith('('):
            opened += 1
            rest = rest[1:].lstrip(' \t')
        if not rest.startswith('False'):
            continue
        if len(rest) > 5 and (rest[5].isalnum() or rest[5] == '_'):
            continue
        rest = rest[5:].lstrip(' \t')
        closed = 0
        while closed < opened and rest.startswith(')'):
            closed += 1
            rest = rest[1:].lstrip(' \t')
        if closed != opened:
            continue
        if (not rest) or rest[0] in ',;)]}\r\n#':
            return True
    return False


def classify_file(path: str, text: str) -> List[Finding]:
    # Declaration files are not runtime source. Returning here also skips
    # the raw-line loop, so a comment or a declare statement is not scanned.
    if declaration_file(path):
        return []
    findings = []  # type: List[Finding]
    lower = path.lower()
    js = javascript_source(lower)
    slashes = []  # type: List[int]
    literals = []  # type: List[tuple]
    literal_starts = []  # type: List[int]
    code = js_code_only(text, slashes, literals, literal_starts) if js else ''
    pattern_code = list(code)
    for start in literal_starts:
        pattern_code[start] = '@'  # Preserve a nonempty token for masked strings.
    for start, end in literals:
        raw = text[start + 1:end - 1]
        # Decode escapes so an equivalent spelling such as "\\x2a" is judged
        # by its value. An undecodable body keeps its raw text for the test.
        decoded = js_string_value(raw) if '\\' in raw else raw
        value = raw if decoded is None else decoded
        # 'origin' keeps quoted cors option keys ({"origin": true}) visible.
        if (value.lower() in ('host', 'listen') or value == 'origin' or re.fullmatch(LOCAL_HEADER_VALUE, value) or value in ('', 'localhost', '127.0.0.1', '::1',
                                                  '0.0.0.0', '::', '*') or value.isascii() and value.isdigit()):
            if text[start] == '`' or value != raw:
                # Constant, no-substitution templates and escaped spellings
                # have the same value as a plain quoted literal for these
                # restricted values. Write the canonical literal, then pad
                # with spaces (keeping line breaks) to preserve offsets.
                canonical = '"' + value + '"'
                breaks = ''.join(c for c in text[start:end] if c in '\r\n')
                pattern_code[start:end] = canonical + breaks + ' ' * (end - start - len(canonical) - len(breaks))
            else:
                pattern_code[start:end] = text[start:end]
    pattern_code = ''.join(pattern_code)
    python_literals = []  # type: List[tuple]
    python_code = python_code_only(text, python_literals) if lower.endswith('.py') else ''
    python_pattern = list(python_code)
    for start, end, value in python_literals:
        if isinstance(value, str) and (value.lower() in ('host', '--host') or re.fullmatch(LOCAL_HEADER_VALUE, value) or value in ('localhost', '127.0.0.1', '::1', '0.0.0.0', '::', '*')):
            raw = text[start:end]
            if raw in ('"' + value + '"', "'" + value + "'"):
                python_pattern[start:end] = raw
            else:
                # A prefixed (r"", u"", constant f""), triple-quoted or
                # escaped spelling has the same value as the plain literal.
                # Write the canonical literal, then pad with spaces (keeping
                # line breaks) so later columns keep their offsets.
                canonical = '"' + value + '"'
                breaks = ''.join(c for c in raw if c in '\r\n')
                python_pattern[start:end] = canonical + breaks + ' ' * (end - start - len(canonical) - len(breaks))
        else:
            # Preserve string concatenation and empty/nonempty semantics without
            # exposing unrelated literal text to the pattern scanner.
            if isinstance(value, bytes):
                placeholder = "b'x'" if value else "b''"
            else:
                placeholder = "'x'" if value else "''"
            python_pattern[start:start + len(placeholder)] = placeholder
    python_pattern = ''.join(python_pattern)
    # A quoted or computed key, such as {"enableDnsRebindingProtection": true},
    # is the same property as the bare name. Write the bare name over the
    # masked literal, padded with spaces, so offsets stay the same.
    guard_code = list(code)
    for start, end in literals:
        raw = text[start + 1:end - 1]
        if text[start] == '`' and '${' in raw:
            continue
        decoded = js_string_value(raw) if '\\' in raw else raw
        if decoded == GUARD_KEY:
            breaks = ''.join(c for c in text[start:end] if c in '\r\n')
            guard_code[start:end] = GUARD_KEY + breaks + ' ' * (end - start - len(GUARD_KEY) - len(breaks))
            if start and code[start - 1] == '[':
                guard_code[start - 1] = ' '
    # A bare key with identifier escapes, such as
    # enableDnsRebindingProtect\u0069on, is the same property too.
    for match in ESCAPED_IDENT_TOKEN.finditer(code):
        if decoded_identifier(match.group()) == GUARD_KEY:
            start, end = match.span()
            guard_code[start:end] = GUARD_KEY + ' ' * (end - start - len(GUARD_KEY))
    guard_code = ''.join(guard_code)
    literal_ends = [end - 1 for _, end in literals]
    guarded = bool(next(guard_matches(guard_code, literal_ends), None)) if js else False
    confident_guard = (bool(next(guard_matches(guard_code[:slashes[0]], literal_ends), None))
                       if slashes else guarded)
    code_lines = []  # type: List[str]
    pattern_lines = []  # type: List[str]
    if js:
        offset = 0
        for raw_line in text.splitlines(keepends=True):
            code_lines.append(code[offset:offset + len(raw_line)])
            pattern_lines.append(pattern_code[offset:offset + len(raw_line)])
            offset += len(raw_line)
    ts = js and lower.endswith(('.ts', '.mts', '.cts'))
    types = None  # type: Optional[TypeContexts]
    offset = 0
    raw_lines = text.splitlines(keepends=True)
    for number, line in enumerate(text.splitlines(), 1):
        # Once slash syntax appears, lexical interpretation can be ambiguous.
        # Keep raw-line checks from that point so masking cannot hide a risk.
        safe_mask = js and (not slashes or offset + len(raw_lines[number - 1]) <= slashes[0])
        check_line = (pattern_lines[number - 1] if safe_mask else
                      python_pattern[offset:offset + len(raw_lines[number - 1])] if lower.endswith('.py') else line)
        if js and not safe_mask and offset < slashes[0]:
            # On the line with the first slash, text before that slash is
            # still lexically unambiguous: keep it masked, use raw text after.
            split = slashes[0] - offset
            check_line = pattern_lines[number - 1][:split] + line[split:]
        if js and not safe_mask:
            # The raw fallback can no longer trust lexical spans. Normalize
            # only exact static risk values, retaining the conservative scan.
            check_line = RAW_LITERAL.sub(normalize_raw_literal, check_line)
        if ts and safe_mask and 'host' in check_line.lower():
            if types is None:
                types = TypeContexts(code, literal_ends)
            for start, end in type_only_host_spans(check_line, offset, types):
                check_line = check_line[:start] + ' ' * (end - start) + check_line[end:]
        line_findings = classify_line(path, number, check_line)
        findings.extend(line_findings)
        if js:
            wildcard, uncertain = js_listen_defaults(check_line, line)
            if not safe_mask and (wildcard or uncertain):
                wildcard, uncertain = False, True
            if wildcard and not any(f.rule == 'bind-all-default' for f in line_findings):
                findings.append(Finding(path, number, 'bind-all-default', BIND_DETAIL))
            elif uncertain and not any(f.rule == 'bind-all-default' for f in line_findings):
                findings.append(Finding(path, number, 'bind-host-uncertain', BIND_UNCERTAIN))
        raw_matches = list(js_identifier_matches(CONSTRUCTOR, line)) if js else []
        code_match = next(js_identifier_matches(CONSTRUCTOR, code_lines[number - 1]), None) if js else None
        if (js and not guarded and code_match) or (lower.endswith('.py') and _python_transport_disabled(python_code[offset:offset + len(raw_lines[number - 1])])):
            findings.append(Finding(path, number, 'transport-without-guard', TRANSPORT_DETAIL))
        elif (js and slashes and raw_matches and not confident_guard
              and (guarded or any(offset + match.start() >= slashes[0] for match in raw_matches))):
            findings.append(Finding(path, number, 'transport-analysis-uncertain',
                                    'slash syntax can hide a constructor or guard; manual review required'))
        offset += len(raw_lines[number - 1])
    if lower.endswith('.py'):
        # Parse complete Python files to find origin values the line scanner
        # missed: multiline values and annotated same-line assignments.
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            tree = None
        if tree is not None:
            reported = {(finding.rule, finding.line) for finding in findings}
            for node in ast.walk(tree):
                annotated_hosts = []  # type: List[tuple]
                if isinstance(node, ast.AnnAssign):
                    target = node.target
                    name = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ''
                    annotated_hosts.append((name, node.value, node.lineno))
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    positional = node.args.posonlyargs + node.args.args
                    pairs = list(zip(positional[len(positional) - len(node.args.defaults):], node.args.defaults))
                    pairs += list(zip(node.args.kwonlyargs, node.args.kw_defaults))
                    annotated_hosts.extend((arg.arg, default, arg.lineno)
                                           for arg, default in pairs if arg.annotation is not None)
                for name, default, host_line in annotated_hosts:
                    if (name in ('host', 'HOST') and isinstance(default, ast.Constant)
                            and isinstance(default.value, str) and default.value in ('0.0.0.0', '::')
                            and ('bind-all-default', host_line) not in reported):
                        findings.append(Finding(path, host_line, 'bind-all-default', BIND_DETAIL))
                        reported.add(('bind-all-default', host_line))
                value = None
                if isinstance(node, ast.keyword) and node.arg == 'allow_origins':
                    value = node.value
                elif isinstance(node, ast.keyword) and node.arg is None and isinstance(node.value, ast.Dict):
                    # CORSMiddleware(app, **{"allow_origins": ["*"]}). The
                    # keyword name is empty because ** expands the dict.
                    # A repeated literal key overwrites the earlier one.
                    # Python keeps the last allow_origins value.
                    effective = None
                    for key, item in zip(node.value.keys, node.value.values):
                        if isinstance(key, ast.Constant) and key.value == 'allow_origins':
                            effective = item
                    if effective is not None and wildcard_origin_value(effective):
                        value = effective
                elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if any((isinstance(target, ast.Name) and target.id == 'allow_origins') or
                           (isinstance(target, ast.Attribute) and target.attr == 'allow_origins') for target in targets):
                        value = node.value
                    disabled_name = ''
                    if isinstance(node, ast.AnnAssign):
                        target = node.target
                        disabled_name = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ''
                    elif len(targets) == 1 and isinstance(targets[0], ast.Name):
                        disabled_name = targets[0].id
                    if (disabled_name == 'enable_dns_rebinding_protection'
                            and isinstance(node.value, ast.Constant) and node.value.value is False
                            and ('transport-without-guard', node.lineno) not in reported):
                        findings.append(Finding(path, node.lineno, 'transport-without-guard', TRANSPORT_DETAIL))
                        reported.add(('transport-without-guard', node.lineno))
                elif (isinstance(node, ast.keyword) and node.arg == 'enable_dns_rebinding_protection'
                      and isinstance(node.value, ast.Constant) and node.value.value is False
                      and ('transport-without-guard', node.lineno) not in reported):
                    findings.append(Finding(path, node.lineno, 'transport-without-guard', TRANSPORT_DETAIL))
                    reported.add(('transport-without-guard', node.lineno))
                # Same-line values the line scanner missed (for example an
                # annotated `allow_origins: list[str] = ["*"]`) are checked too.
                if value is not None and wildcard_origin_value(value):
                    value_end = getattr(value, 'end_lineno', None) or value.lineno
                    if not any(f.rule == 'wildcard-cors' and node.lineno <= f.line <= value_end for f in findings):
                        findings.append(Finding(path, node.lineno, 'wildcard-cors', CORS_DETAIL))
    if js:
        # A newline may separate the method from its opening parenthesis.
        # Search raw suffixes after slash ambiguity, and otherwise masked code.
        scan_text = pattern_code if not slashes else pattern_code[:slashes[0]] + text[slashes[0]:]
        newlines = []  # type: List[int]
        line_end = 0
        for raw_line in raw_lines[:-1]:
            line_end += len(raw_line)
            newlines.append(line_end)
        # A newline may separate the constructor name from "(".
        # Same-line calls are already reported by the line scan above.
        reported_transport = {(finding.rule, finding.line) for finding in findings
                              if finding.rule in ('transport-without-guard', 'transport-analysis-uncertain')}
        uncertain_detail = 'slash syntax can hide a constructor or guard; manual review required'

        def add_split(start: int, rule: str) -> None:
            line_no = bisect.bisect_right(newlines, start) + 1
            key = (rule, line_no)
            if key in reported_transport:
                return
            detail = TRANSPORT_DETAIL if rule == 'transport-without-guard' else uncertain_detail
            findings.append(Finding(path, line_no, rule, detail))
            reported_transport.add(key)

        for start in constructor_split_calls(text, code):
            if not guarded:
                add_split(start, 'transport-without-guard')
            elif slashes and not confident_guard:
                add_split(start, 'transport-analysis-uncertain')
        if slashes and not confident_guard:
            for start in constructor_split_calls(text, text):
                if not guarded and start < slashes[0]:
                    continue
                line_no = bisect.bisect_right(newlines, start) + 1
                if ('transport-without-guard', line_no) in reported_transport:
                    continue
                add_split(start, 'transport-analysis-uncertain')
        multiline_ref = r"(?:\.[ \t\r\n\u2028\u2029]*listen|\[[ \t\r\n\u2028\u2029]*[\"'`]listen[\"'`][ \t\r\n\u2028\u2029]*\])(?:!|\?\.)?[ \t\r\n\u2028\u2029]*\("
        for match in re.finditer(multiline_ref, scan_text):
            if not any(char in match.group() for char in '\r\n\u2028\u2029'):
                continue
            line_no = bisect.bisect_right(newlines, match.start()) + 1
            # Only analyze a complete same-line argument tail before slash
            # ambiguity. Otherwise preserve the conservative uncertainty.
            line_index = bisect.bisect_right(newlines, match.end())
            end = newlines[line_index] if line_index < len(newlines) else len(text)
            if end - match.end() > 4096:
                findings.append(Finding(path, line_no, 'bind-host-uncertain', BIND_UNCERTAIN))
                continue
            if slashes and end > slashes[0]:
                findings.append(Finding(path, line_no, 'bind-host-uncertain', BIND_UNCERTAIN))
                continue
            # Limit the candidate to this call. Masked strings/comments cannot
            # change the parenthesis balance; preserved literals need quoting.
            depth = 1
            quote = ''
            escaped = False
            close = None
            for offset in range(match.end(), end):
                char = scan_text[offset]
                if quote:
                    if escaped:
                        escaped = False
                    elif char == '\\':
                        escaped = True
                    elif char == quote:
                        quote = ''
                elif char in "\"'`":
                    quote = char
                elif char == '(':
                    depth += 1
                elif char == ')':
                    depth -= 1
                    if depth == 0:
                        close = offset + 1
                        break
            if close is None:
                findings.append(Finding(path, line_no, 'bind-host-uncertain', BIND_UNCERTAIN))
                continue
            end = close
            prefix = re.sub(r'[\r\n\u2028\u2029]', ' ', scan_text[match.start():match.end()])
            candidate = prefix + scan_text[match.end():end]
            raw = prefix + text[match.end():end]
            wildcard, uncertain = js_listen_defaults(candidate, raw)
            if wildcard:
                findings.append(Finding(path, line_no, 'bind-all-default', BIND_DETAIL))
            elif uncertain:
                findings.append(Finding(path, line_no, 'bind-host-uncertain', BIND_UNCERTAIN))
        # A cors call whose options object spans lines: cors({\n origin: "*"\n}).
        cors_lines = {f.line for f in findings if f.rule == 'wildcard-cors'}
        for start in multiline_cors_wildcard(scan_text, js):
            line_no = bisect.bisect_right(newlines, start) + 1
            if line_no not in cors_lines:
                cors_lines.add(line_no)
                findings.append(Finding(path, line_no, 'wildcard-cors', CORS_DETAIL))
    return findings
