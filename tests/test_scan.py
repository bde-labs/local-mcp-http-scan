import io
import pathlib
import re
import tempfile
import time
import unittest
from unittest.mock import patch
from typing import List, Tuple
from local_mcp_http_scan.classify import Finding, classify_file, classify_line
from local_mcp_http_scan.load import Snapshot, load_folder
from local_mcp_http_scan.report import render, scan
from local_mcp_http_scan.cli import main


class Entry:
    def __init__(self, name: str, directory: bool = False) -> None:
        self.name = name
        self.directory = directory

    def is_dir(self, follow_symlinks: bool = True) -> bool:
        return self.directory

    def is_file(self, follow_symlinks: bool = True) -> bool:
        return not self.directory


class Entries:
    def __init__(self, entries: List[Entry]) -> None:
        self.entries = entries

    def __enter__(self) -> List[Entry]:
        return self.entries

    def __exit__(self, *args: object) -> None:
        pass


class ScannerTests(unittest.TestCase):
    def check_line(self, text: str, rule: str, expected: bool = True) -> None:
        self.assertEqual(any(f.rule == rule for f in classify_line('x.py', 1, text)), expected)

    def check_js_line(self, text: str, rule: str, expected: bool = True) -> None:
        self.assertEqual(any(f.rule == rule for f in classify_line('x.js', 1, text)), expected)

    def check_cors_wildcard_line(self, text: str) -> None:
        """A JavaScript cors wildcard line is reported in JavaScript. In Python
        it is reported only when the wildcard is not origin: true."""
        self.check_js_line(text, 'wildcard-cors', True)
        self.check_line(text, 'wildcard-cors', re.search(r'origin:[ \t(]*true', text) is None)

    def check_file(self, path: str, text: str, count: int) -> None:
        self.assertEqual(sum(f.rule == 'transport-without-guard' for f in classify_file(path, text)), count)

    def load_fake(self, entries: List[Entry], data: bytes = b'', symlinks: Tuple[str, ...] = ()) -> Snapshot:
        with patch('local_mcp_http_scan.load.os.scandir', return_value=Entries(entries)):
            return load_folder('root', is_symlink=lambda path: path.rsplit('/', 1)[-1] in symlinks, read_bytes=lambda path: data)

    def cli(self, args: List[str]) -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = main(args, out, err)
        return code, out.getvalue(), err.getvalue()

    def test_host_request_url_hostname_localhost(self) -> None:
        self.check_line('request.url.hostname == "localhost"', 'host-header-as-peer', True)

    def test_host_request_headers_bracket_double(self) -> None:
        self.check_line('request.headers["host"] == "localhost"', 'host-header-as-peer', True)

    def test_host_request_headers_bracket_single(self) -> None:
        self.check_line("request.headers['host'] == 'localhost'", 'host-header-as-peer', True)

    def test_host_request_headers_get_double(self) -> None:
        self.check_line('request.headers.get("host") == "localhost"', 'host-header-as-peer', True)

    def test_host_request_headers_get_single(self) -> None:
        self.check_line("request.headers.get('host') == 'localhost'", 'host-header-as-peer', True)

    def test_host_request_headers_get_with_default(self) -> None:
        for access in (
            'request.headers.get("host", "")',
            "request.headers.get('host', '')",
            'request.headers.get("host", None)',
            'request.headers.get("HoSt", os.getenv("FALLBACK", ""))',
            'request . headers . get( "host" , "" )',
        ):
            with self.subTest(access=access):
                self.check_line(access + ' == "localhost"', 'host-header-as-peer')
        self.check_line('request.headers.get("host", "")', 'host-header-as-peer', False)
        self.check_line('request.headers.get("hostile", "") == "localhost"', 'host-header-as-peer', False)
        self.check_line('host = request.headers.get("host", "localhost")', 'host-header-as-peer', False)
        self.check_line('request.headers.get("host", "localhost") == "127.0.0.1"', 'host-header-as-peer', True)

    def test_host_get_defaults_stay_linear(self) -> None:
        line = 'request.headers.get("host",' * 2000
        started = time.process_time()
        self.check_line(line + ' == "localhost"', 'host-header-as-peer', False)
        self.assertLess(time.process_time() - started, 1.0)

    def test_codex_long_masked_line_member_dots_stay_linear(self) -> None:
        # Codex r4800173254: a masked string is a long run of spaces. Member
        # dots and optional chains must not rescan that run at every offset.
        pad = ' ' * 65536
        host = 'if (req . headers . host === "localhost") { const s = "' + pad + '"; }'
        started = time.process_time()
        self.assertTrue(any(f.rule == 'host-header-as-peer' for f in classify_line('x.js', 1, host)))
        self.assertLess(time.process_time() - started, 1.0)
        started = time.process_time()
        self.assertFalse(any(f.rule == 'host-header-as-peer' for f in classify_line('x.js', 1, pad)))
        self.assertLess(time.process_time() - started, 1.0)
        chained = 'if (req ?. headers ?. host === "localhost") { const s = "' + pad + '"; }'
        started = time.process_time()
        self.assertTrue(any(f.rule == 'host-header-as-peer' for f in classify_line('x.js', 1, chained)))
        self.assertLess(time.process_time() - started, 1.0)

    def test_host_header_name_is_case_insensitive(self) -> None:
        for access in ('request.headers["Host"]', "request.headers[ 'HOST' ]", 'request.headers.get("HoSt")'):
            with self.subTest(access=access):
                self.check_line(access + ' == "localhost"', 'host-header-as-peer')
        self.check_line('request.headers.get("Hostile") == "localhost"', 'host-header-as-peer', False)

    def test_host_req_hostname(self) -> None:
        self.check_line('req.hostname == "localhost"', 'host-header-as-peer', True)

    def test_host_req_headers_host(self) -> None:
        self.check_line('req.headers.host == "localhost"', 'host-header-as-peer', True)

    def test_host_local_literal_127(self) -> None:
        self.check_line('req.hostname == "127.0.0.1"', 'host-header-as-peer', True)

    def test_host_local_literal_ipv6(self) -> None:
        self.check_line("req.hostname == '::1'", 'host-header-as-peer', True)

    def test_host_peer_client_host_not_reported(self) -> None:
        self.check_line('request.client.host == "localhost"', 'host-header-as-peer', False)

    def test_host_peer_remote_address_not_reported(self) -> None:
        self.check_line('req.socket.remoteAddress == "localhost"', 'host-header-as-peer', False)

    def test_host_token_without_literal_not_reported(self) -> None:
        self.check_line('req.hostname', 'host-header-as-peer', False)

    def test_cors_allow_origins_star(self) -> None:
        self.check_line('allow_origins=["*"]', 'wildcard-cors', True)

    def test_cors_allow_origins_star_with_whitespace_and_trailing_comma(self) -> None:
        for line in ('allow_origins=[ "*" ]', "allow_origins=[ '*', ]", 'allow_origins=["*",]'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)

    def test_cors_wildcard_in_multiple_origins(self) -> None:
        for line in ('allow_origins=["*", "https://trusted.example"]',
                     'allow_origins=["https://trusted.example", "*"]',
                     'allow_origins=["https://example/a,b", "*", "safe"]',
                     'allow_origins=[f"https://{host}", "*"]',
                     'allow_origins=["safe" + suffix, "*"]',
                     'allow_origins=["*"] + extra_origins',
                     'allow_origins=list(["*"])',
                     'allow_origins=["*"] * 2',
                     'allow_origins=(["*"])[0:1]',
                     'allow_origins=["*"][0]',
                     'allow_origins=["safe", "*"][1:]',
                     'allow_origins=["safe", "*"][-1]',
                     'allow_origins=["*"][:]',
                     'allow_origins=["*"][index]',
                     'allow_origins=safe; allow_origins=["*"]',
                     'allow_origins=["*" for _ in range(1)]',
                     'allow_origins=[*base, "*"]',
                     'allow_origins=tuple(["*"]) if dev else ["safe"]',
                     'allow_origins=sorted({"*", "safe"})'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)
        for line in ('allow_origins=["https://example/*", "safe"]',
                     'allow_origins=["safe"]; other=["safe", "*"]',
                     'allow_origins=[' + ' ' * 50000 + 'x]',
                     'allow_origins=["https://example/,\"*\"", "safe"]',
                     # A static slice or index can drop the wildcard element.
                     'allow_origins=["*"][0:0]',
                     'allow_origins=["*", "https://safe"][1:]',
                     'allow_origins=["safe", "*"][0:1]',
                     'allow_origins=["*", "safe"][-1:]',
                     # "*" outside the value: a comprehension's input or
                     # filter, or an argument of a call that is not a
                     # list()-style conversion.
                     'allow_origins = [x for x in ["*"] if False]',
                     'allow_origins = [o for o in origins if o != "*"]',
                     'allow_origins = load(["*"])',
                     'allow_origins = [o.strip() for o in env("ORIGINS", "*").split(",")]'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)

    def test_codex_concatenated_element_is_tested_as_one_string(self) -> None:
        # Starlette tests "*" in allow_origins: an element built by + is the
        # folded string, so "*" + ".example.com" is not the wildcard element.
        for line in ('allow_origins=["*" + ".example.com"]',
                     'allow_origins=["https://" + "*"]',
                     'allow_origins=["*" + suffix]',
                     'allow_origins=[f"*" + ".a"]',
                     'allow_origins=["*" + ".a" for _ in range(1)]'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)
        for line in ('allow_origins=["*" + ""]',
                     'allow_origins=["" + "*"]',
                     'allow_origins=[f"" + "*" + ""]',
                     'allow_origins=["*" * 1 + ""]',
                     'allow_origins=["safe", "" + "*"]',
                     'allow_origins="https://" + "*"',
                     'allow_origins=["*" + "" for _ in range(1)]'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)

    def test_python_annotated_wildcard_binds(self) -> None:
        for source in ('host: str = "0.0.0.0"', 'HOST: Final[str] = "::"',
                       'self.host: str = "0.0.0.0"',
                       'def run(host: str = "0.0.0.0"): pass',
                       'async def run(*, HOST: str = "::"): pass'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('x.py', source)))
        for source in ('host: str = "127.0.0.1"',
                       'def run(host: str, path: str = "0.0.0.0"): pass',
                       'note: str = "host: str = 0.0.0.0"'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'bind-all-default' for f in classify_file('x.py', source)))

    def test_codex_env_default_requires_whole_os_identifier(self) -> None:
        # os must be a whole identifier, not the suffix of myos.
        for source in ('host = os.environ.get("HOST", "0.0.0.0")',
                       'host = os.getenv("HOST", "::")',
                       'run(os.getenv("HOST", "0.0.0.0"))',
                       'host = a\u0301os.getenv("HOST", "0.0.0.0") or os.getenv("HOST", "0.0.0.0")'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('x.py', source)))
        for source in ('host = myos.environ.get("HOST", "0.0.0.0")',
                       'host = myos.getenv("HOST", "0.0.0.0")',
                       'host = _os.getenv("HOST", "::")',
                       'host = cos.environ.get("HOST", "0.0.0.0")',
                       'host = a\u0301os.getenv("HOST", "0.0.0.0")',
                       'host = a\u0301os.environ.get("HOST", "::")'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'bind-all-default' for f in classify_file('x.py', source)))

    def test_codex_escaped_origin_key_after_slash_fallback(self) -> None:
        # An escaped origin key stays visible in the raw
        # fallback that starts after an earlier slash such as 6 / 2.
        for key in ('["ori\\x67in"]', '["ori\\u0067in"]', "['\\x6frigin']",
                    '[`ori\\x67in`]', '"ori\\x67in"'):
            source = 'const x = 6 / 2;\napp.use(cors({' + key + ': "*"}));\n'
            with self.subTest(key=key):
                found = [f.line for f in classify_file('a.js', source) if f.rule == 'wildcard-cors']
                self.assertEqual(found, [2])
        source = 'const x = 6 / 2;\napp.use(cors({["ori\\x67in"]: allowList}));\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('a.js', source)))

    def test_codex_python_prefixed_bind_literals(self) -> None:
        # A prefixed, constant f-string or triple-quoted spelling has the
        # same value as the plain literal, so it binds all interfaces too.
        for source in ('host = r"0.0.0.0"\n', 'uvicorn.run(app, host=u"0.0.0.0")\n', 'host = f"0.0.0.0"\n',
                       'host = """0.0.0.0"""\n', "host = R'::'\n", 'host = rf"0.0.0.0"\n',
                       'host = "0.0.0.0"\nport = 1\nother = r"::"\n'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('x.py', source)))
        # Bytes, f-strings with a replacement field and other hosts are not.
        for source in ('host = rb"0.0.0.0"\n', 'host = f"{h}"\n', 'host = f"0.0.0.0{x}"\n',
                       'host = r"127.0.0.1"\n', 'host = f"{{0.0.0.0}}"\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'bind-all-default' for f in classify_file('x.py', source)))

    def test_codex_prefixed_bind_keeps_later_columns(self) -> None:
        # The canonical literal is padded, so the line after still matches.
        source = 'host = r"""0.0.0.0"""; x = 1\nhost = "::"\n'
        self.assertEqual([f.line for f in classify_file('x.py', source) if f.rule == 'bind-all-default'], [1, 2])

    def test_codex_quoted_rebinding_protection_key_is_a_guard(self) -> None:
        template = 'const t = new StreamableHTTPServerTransport({%s});\n'
        for key in ('"enableDnsRebindingProtection": true', "'enableDnsRebindingProtection' : true",
                    '["enableDnsRebindingProtection"]: true', '[`enableDnsRebindingProtection`]: true',
                    '"enable\\x44nsRebindingProtection": true'):
            with self.subTest(key=key):
                self.check_file('x.ts', template % key, 0)
        for key in ('"enableDnsRebindingProtection": false', 'x: "enableDnsRebindingProtection: true"',
                    '"xenableDnsRebindingProtection": true', '[`${k}enableDnsRebindingProtection`]: true',
                    '[k]: true'):
            with self.subTest(key=key):
                self.check_file('x.ts', template % key, 1)

    def test_codex_guard_value_must_be_literal_true(self) -> None:
        # Codex r4798080375: an expression that only starts with true may be
        # false at runtime, so it is not a guard.
        template = 'const t = new StreamableHTTPServerTransport({%s});\n'
        for value in ('true && false', 'true ? false : true', 'trueValue', 'true || x', 'true\n  && off',
                      'true_', 'true$'):
            with self.subTest(value=value):
                self.check_file('x.ts', template % ('enableDnsRebindingProtection: ' + value), 1)
        for value in ('true', 'true ', 'true\n', 'true, other: 1', 'true /* on */'):
            with self.subTest(value=value):
                self.check_file('x.ts', template % ('enableDnsRebindingProtection: ' + value), 0)

    def test_codex_parenthesized_true_is_a_guard(self) -> None:
        # Codex r4801701118: transparent parentheses still leave literal true.
        template = 'const t = new StreamableHTTPServerTransport({%s});\n'
        for value in ('(true)', '( true )', '((true))', '(\ntrue\n)', '(true as const)',
                      '(true)!', '(true satisfies boolean)',
                      '(' * 9 + 'true' + ')' * 9,
                      '(' * 32 + 'true' + ')' * 32):
            with self.subTest(value=value):
                self.check_file('x.ts', template % ('enableDnsRebindingProtection: ' + value), 0)
        for value in ('(true && false)', '(true) && false', '(true ? false : true)', '(trueValue)',
                      '((true)', '(false)',
                      '(' * 9 + 'true' + ')' * 8,
                      '(' * 9 + 'true && false' + ')' * 9):
            with self.subTest(value=value):
                self.check_file('x.ts', template % ('enableDnsRebindingProtection: ' + value), 1)

    def test_codex_static_slice_drops_wildcard_origin(self) -> None:
        # Codex r4801701105: a slice that removes "*" is not wildcard CORS.
        for line in ('allow_origins = ["*"][0:0]',
                     'allow_origins = ["*", "https://safe"][1:]',
                     'allow_origins = ["safe", "*"][0:1]',
                     'allow_origins = [["safe", "*"]][0][0:1]',
                     'allow_origins = [["safe", "*"]][0][0]',
                     'allow_origins = [["*"]][1][0]'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
                self.check_line(line, 'wildcard-cors', False)
        for line in ('allow_origins = ["*"][0:1]',
                     'allow_origins = ["*", "https://safe"][0]',
                     'allow_origins = ["*"][index]',
                     'allow_origins = [["safe", "*"]][0][1:]',
                     'allow_origins = [["*"]][0][0]',
                     'allow_origins = ([["safe"], ["*"]])[1][0]'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
                self.check_line(line, 'wildcard-cors', True)

    def bind_lines(self, path: str, source: str) -> List[int]:
        return [f.line for f in classify_file(path, source) if f.rule == 'bind-all-default']

    def test_codex_typescript_type_only_host_is_not_a_bind(self) -> None:
        # Codex r4798080385: erased TypeScript types create no binding.
        for source in ('interface Options { host: "0.0.0.0" }\n',
                       'interface Options {\n  host: "0.0.0.0";\n  port: number;\n}\n',
                       'type T = { host: "0.0.0.0" };\n',
                       'function start(opts: { host: "0.0.0.0" }) {}\n',
                       'function start(host: "0.0.0.0") {}\n',
                       'const start = (host: "::", port: number) => port;\n',
                       'let host: "0.0.0.0" | "127.0.0.1";\n',
                       'class S { private host: "0.0.0.0"; }\n',
                       'declare const host: "::";\n'):
            for path in ('x.ts', 'x.mts', 'x.cts'):
                with self.subTest(source=source, path=path):
                    self.assertEqual(self.bind_lines(path, source), [])
        # Runtime values still bind: object literals, assignments, defaults.
        for source in ('const opts = { host: "0.0.0.0" };\n',
                       'start({ host: "0.0.0.0" });\n',
                       'host = "0.0.0.0";\n',
                       'const opts: Options = { host: "0.0.0.0" };\n',
                       'function f() {\n  return { host: "::" };\n}\n',
                       'const h = c ? host : "0.0.0.0";\n'):
            with self.subTest(source=source):
                self.assertEqual(self.bind_lines('x.ts', source), [1] if source.count('\n') == 1 else [2])
        # JavaScript has no type annotations: the same text there is not erased.
        self.assertEqual(self.bind_lines('x.js', 'interface Options { host: "0.0.0.0" }\n'), [1])

    def test_codex_process_env_host_fallback_wildcard_scope(self) -> None:
        # Codex r4798080396: only a wildcard in the HOST fallback chain counts.
        for line in ('const host = process.env.HOST || "localhost"; const note = "0.0.0.0";',
                     'const host = process.env.HOST ?? "127.0.0.1", other = "::";',
                     'const a = process.env.HOSTNAME || "0.0.0.0";',
                     'const host = process.env.HOST; const b = x || "0.0.0.0";'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', False)
        for line in ('const host = process.env.HOST || "0.0.0.0";',
                     'const host = process.env.HOST ?? process.env.BIND ?? "::";',
                     'listen(process.env.HOST||"0.0.0.0")',
                     'const host = process . env . HOST ?? "0.0.0.0";'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', True)

    def test_codex_erased_typescript_suffix_after_true_guard(self) -> None:
        # Codex r4798240554: as, satisfies and a non-null ! are erased, so
        # the value is still the literal true.
        template = 'const t = new StreamableHTTPServerTransport({%s});\n'
        for value in ('true as const', 'true satisfies boolean', 'true!', 'true !', 'true as const, other: 1',
                      'true as boolean as true', 'true!\n', 'true satisfies Opts.Flag', 'true as Flag[]'):
            with self.subTest(value=value):
                self.check_file('x.ts', template % ('enableDnsRebindingProtection: ' + value), 0)
        for value in ('true as const && false', 'true satisfies boolean ? a : b', 'true! || x', 'true !== x',
                      'true as', 'true asConst', 'true satisfies'):
            with self.subTest(value=value):
                self.check_file('x.ts', template % ('enableDnsRebindingProtection: ' + value), 1)

    def test_codex_typescript_annotation_keeps_runtime_default(self) -> None:
        # Codex r4798240545: the annotation is erased, the initializer is not.
        for source in ('function start(host: "0.0.0.0" = "0.0.0.0") {}\n',
                       'function start(host: "::" | "127.0.0.1" = "::", port = 1) {}\n',
                       'let host: "0.0.0.0" = "0.0.0.0";\n',
                       'const start = (host: "::" = "::") => host;\n',
                       'class S { private host: "0.0.0.0" = "0.0.0.0"; }\n'):
            with self.subTest(source=source):
                self.assertEqual(self.bind_lines('x.ts', source), [1])
        # A safe or absent initializer still binds nothing.
        for source in ('function start(host: "0.0.0.0" = "127.0.0.1") {}\n',
                       'let host: "0.0.0.0" | "::" = "localhost";\n',
                       'function start(host: "0.0.0.0", port = 3000) {}\n',
                       'let host: (x: "::") => "0.0.0.0" = pick;\n'):
            with self.subTest(source=source):
                self.assertEqual(self.bind_lines('x.ts', source), [])

    def test_codex_erased_typescript_suffix_after_cors_origin_literal(self) -> None:
        # Codex r4798565322 (bde-labs#35): as, satisfies and ! are erased, so
        # the origin value is still the wildcard literal or true.
        for line in ('cors({origin: "*" as const})', 'cors({origin: true satisfies boolean})',
                     "cors({origin: '*' as const, credentials: false})", 'cors({origin: true!})',
                     'cors({origin: ("*" as const)})', 'cors({origin: ("*") as const})',
                     'cors({origin: (true satisfies boolean) as true })', 'cors({origin: "*" as Origin[]})',
                     'app.use(cors({credentials: true, origin: "*" as const,'):
            with self.subTest(line=line):
                self.check_cors_wildcard_line(line)
        for line in ('cors({origin: "*" as const && allowList})', 'cors({origin: true satisfies boolean ? a : b})',
                     'cors({origin: ("*" as const).slice(1)})', 'cors({origin: true! || allowList})',
                     'cors({origin: "*" asConst})', 'cors({origin: true as})'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)

    def test_codex_comment_after_cors_origin_literal_on_raw_text(self) -> None:
        # An ambiguous slash makes classify_file() scan raw text, so a comment
        # after the origin literal is still there. A comment does not change
        # the value, so the wildcard is reported, while a line comment still
        # ends at its line break so a continuation on the next line counts.
        for source in ('const r = a / b; app.use(cors({origin: "*" /* any */}));\n',
                       'const r = a / b; app.use(cors({origin: true // all\n}));\n',
                       'const re = /x/; app.use(cors({origin: true /* all */, credentials: true}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as const /* any */}));\n',
                       'const r = a / b; app.use(cors({origin: /* any */ ("*" /* x */) /* y */}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: "*", // any\n  credentials: true,\n}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: true // all\n}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: "*" // any\n  as const\n}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as const /* && note */}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as const /* || ? , ] ) */}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as (string /* ) */) /* [ */}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as T extends infer U /* ? */ extends string ? A : B}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as /* infer */ U extends string ? A : B}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as 1. /* c */ extends number ? A : B}));\n',
                       'const r = a / b; app.use(cors(({origin: "*" as const /* ) */})));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: "*" as const // && note )\n}));\n'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        for source in ('const r = a / b; app.use(cors({origin: "*" /* any */ && allowList}));\n',
                       'const r = a / b; app.use(cors({origin: true /* all */ ? allowList : false}));\n',
                       'const r = a / b; app.use(cors({origin: ("*" /* x */).slice(1)}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as const /* , */ && allowList}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as const /* && */ ? allowList : false}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as ns /* c */ . /* c */ extends ? allowList : false}));\n',
                       'const r = a / b; app.use(cors({origin: "*" as /* comment only */}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: "*" as const // note\n  && allowList\n}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: "*" // comment\n  && allowList\n}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: true // comment\n  ? allowList : false\n}));\n',
                       'const r = a / b;\napp.use(cors({\n  origin: ("*") // comment\n  .slice(1)\n}));\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        # Chained conditional types after comments stay linear in size.
        chained = '/* c */ T extends U ? A : ' * 4000 + 'B'
        long_source = 'const r = a / b; app.use(cors({origin: "*" as ' + chained + '}));\n'
        started = time.process_time()
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', long_source)))
        self.assertLess(time.process_time() - started, 3.0)

    def test_codex_complete_typescript_assertion_type_after_cors_origin(self) -> None:
        # Codex r4798689862: the whole asserted type is erased, not only a
        # plain, dotted or array name.
        for line in ('cors({origin: "*" as CorsOptions["origin"]})', 'cors({origin: "*" as Array<string>})',
                     'cors({origin: "*" as "*"})', "cors({origin: '*' as '*', credentials: false})",
                     'cors({origin: true as Record<string, boolean>[keyof X]})',
                     'cors({origin: ("*" as Readonly<Array<string>>)})', 'cors({origin: "*" as { a: 1 }})',
                     'cors({origin: "*" satisfies CorsOptions["origin"]! })',
                     'cors({origin: "*" as (() => string) | "*"})',
                     'app.use(cors({origin: "*" as Array<string>,'):
            with self.subTest(line=line):
                self.check_cors_wildcard_line(line)
        for line in ('cors({origin: "*" as Array<string> && allowList})',
                     'cors({origin: ("*" as CorsOptions["origin"]).slice(1)})',
                     'cors({origin: "*" as Array<string})', 'cors({origin: "*" as ]})',
                     'cors({origin: "*" as "*" || allowList})'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)

    def test_codex_bracketed_process_env_host_fallback(self) -> None:
        # Codex r4798565337 (bde-labs#35): bracket access is the same variable.
        for line in ('const host = process.env["HOST"] || "0.0.0.0";',
                     "const host = process.env['HOST'] ?? '::';",
                     'const host = process.env[`HOST`] || "0.0.0.0";',
                     'listen(process . env [ "HOST" ]||"0.0.0.0")'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', True)
        for line in ('const host = process.env["HOSTNAME"] || "0.0.0.0";',
                     'const host = process.env["HOST"] || "127.0.0.1", w = "::";',
                     'const host = process.env[key] || "localhost";',
                     'const host = process.env["HOST"]; const b = x || "0.0.0.0";'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', False)

    def test_codex_process_env_host_fallback_parentheses_and_calls(self) -> None:
        # Codex r4798240561: parentheses and calls stay in the fallback chain.
        for line in ('const host = process.env.HOST || (config.host || "0.0.0.0");',
                     'const host = process.env.HOST || ("0.0.0.0");',
                     'const host = process.env.HOST ?? pick(cfg, "::");',
                     'const host = process.env.HOST || cfg?.host || "0.0.0.0";',
                     'const host = process.env.HOST || cfg["host"] || "0.0.0.0";',
                     'const host = process.env.HOST || (dev ? "0.0.0.0" : "127.0.0.1");',
                     'listen(port, process.env.HOST || `${a}` || "0.0.0.0")'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', True)
        for line in ('listen(process.env.HOST || "127.0.0.1", "0.0.0.0")',
                     'const h = (process.env.HOST || "localhost"), w = "::";',
                     'const h = process.env.HOST || ";" || "localhost"; const w = "0.0.0.0";',
                     'const h = process.env.HOST || x ? "0.0.0.0" : y;',
                     'const o = { a: process.env.HOST || "localhost", b: "0.0.0.0" };',
                     'const h = process.env.HOST || ")"; const w = "0.0.0.0";'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', False)

    def test_codex_bind_literal_is_the_complete_assigned_value(self) -> None:
        # Codex r4803644915: a wildcard prefix that is called or extended
        # is not the assigned address.
        for line in ('const host = "0.0.0.0".replaceAll("0", "1");',
                     "const host = '0.0.0.0'.replaceAll('0', '1');",
                     'host = "0.0.0.0" + suffix;',
                     'HOST = "::" + suffix',
                     'const host = "0.0.0.0".slice(0, 3);',
                     'host = "0.0.0.0" != other;',
                     'const host = "0.0.0.0" as const + suffix;',
                     'host = "0.0.0.0" as;',
                     'const host = "0.0.0.0" as string === suffix;',
                     'const host = "0.0.0.0" as string == suffix;',
                     'const host = "0.0.0.0" as string !== suffix;',
                     'const host = "0.0.0.0" as string != other;',
                     'const host = "0.0.0.0" as string ? a : b;',
                     'const host = "0.0.0.0" as Foo<T extends string> ? a : b;',
                     'const host = "0.0.0.0" as string extends string ? string : never + suffix;'):
            with self.subTest(line=line):
                self.check_js_line(line, 'bind-all-default', False)
                self.check_line(line, 'bind-all-default', False)
        for line in ('const host = "0.0.0.0";',
                     'host = "0.0.0.0"',
                     'const opts = { host: "0.0.0.0" };',
                     'start({ host: "::" });',
                     'listen(app, host="0.0.0.0")',
                     'const host = "0.0.0.0" as const;',
                     'const host = "0.0.0.0" satisfies string;',
                     'const host = "0.0.0.0"!;',
                     'const host = "0.0.0.0" as Foo.Bar;',
                     'const host = "0.0.0.0" as string extends string ? string : never;',
                     'const host = "0.0.0.0" as T extends U ? A extends B ? C : D : E;',
                     'const host = "0.0.0.0" as T extends infer U ? U : never;',
                     'const host = "0.0.0.0" as Foo<T extends U ? A : B>;',
                     'const host = "0.0.0.0" as (string extends string ? string : never);'):
            with self.subTest(line=line):
                self.check_js_line(line, 'bind-all-default', True)
        for source in ('const host = "0.0.0.0".replaceAll("0", "1");\n',
                       'host = "0.0.0.0" + suffix;\n',
                       'const host = "0.0.0.0" as const + suffix;\n',
                       'const host = "0.0.0.0" as string === suffix;\n',
                       'const host = "0.0.0.0" as string ? a : b;\n'):
            with self.subTest(source=source):
                self.assertEqual(self.bind_lines('x.ts', source), [])
                self.assertEqual(self.bind_lines('x.py', source), [])
        for source in ('const host = "0.0.0.0";\n',
                       'const host = "0.0.0.0" as const;\n',
                       'const host = "0.0.0.0"!; \n',
                       'const host = "0.0.0.0" as string extends string ? string : never;\n',
                       'const host = "0.0.0.0" as T extends U ? A extends B ? C : D : E;\n'):
            with self.subTest(source=source):
                self.assertEqual(self.bind_lines('x.ts', source), [1])

    def test_python_many_annotated_binds(self) -> None:
        source = 'host: str = "0.0.0.0"\n' * 2000
        self.assertEqual(sum(f.rule == 'bind-all-default' for f in classify_file('x.py', source)), 2000)

    def test_python_set_wildcard_origins(self) -> None:
        for source in ('allow_origins={"*"}', 'allow_origins={"safe", "*"}',
                       'middleware(allow_origins={\n "safe", "*"\n})'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', 'allow_origins={"safe"}')))

    def test_cors_multiline_python_values(self) -> None:
        for source in ('allow_origins=[\n  "safe",\n  "*",\n]\n',
                       'middleware(allow_origins=[\n  "*",\n  "safe",\n])\n',
                       'allow_origins = fallback or [\n  "safe", "*"\n]\n',
                       'self.allow_origins = [\n  "safe", "*"\n]\n'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py',
            'middleware(allow_origins=[\n  "safe"\n], other=["*"])\n')))

    def test_cors_annotated_same_line_python_values(self) -> None:
        for source in ('allow_origins: list[str] = ["*"]\n',
                       'allow_origins: List[str] = ["safe", "*"]\n',
                       'class Settings:\n    allow_origins: set[str] = {"*"}\n',
                       'self.allow_origins: list = ["*"]\n'):
            with self.subTest(source=source):
                cors = [f for f in classify_file('x.py', source) if f.rule == 'wildcard-cors']
                self.assertEqual(len(cors), 1)
        for source in ('allow_origins: list[str] = ["safe"]\n', 'allow_origins: list[str]\n',
                       'allow_origins: list[str] = load()  # ["*"]\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        self.assertEqual(sum(f.rule == 'wildcard-cors' for f in classify_file('x.py', 'allow_origins = ["*"]\n')), 1)

    def test_cors_multiline_deep_expression_does_not_recurse(self) -> None:
        source = 'allow_origins = (\n' + 'x + ' * 1200 + '["*"]\n)\n'
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_cors_deep_string_multiplication_does_not_recurse(self) -> None:
        # About 1,000 left-associated repetitions followed by +: the fold is
        # iterative and the folded size is capped, so the scan completes.
        source = 'allow_origins = [(' + '"a"' + ' * 2' * 1000 + ') + "b"]\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        source = 'allow_origins = [("*"' + ' * 1' * 1000 + ') + ""]\n'
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_cors_over_limit_string_times_zero_is_empty(self) -> None:
        # An intermediate over the fold limit, then * 0, is the empty string,
        # so the element is exactly "*".
        source = 'allow_origins = [("a" * 64 * 64 * 2 * 0) + "*"]\n'
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        source = 'allow_origins = [("a" * 64 * 64 * 2 * 1) + "*"]\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_cors_many_multiline_calls_are_linear(self) -> None:
        # Each nested call is skipped in one step by the outer call.
        source = 'cors(\n' * 20000 + ')' * 20000 + '\n'
        started = time.process_time()
        findings = classify_file('x.ts', source)
        self.assertLess(time.process_time() - started, 5.0)
        self.assertEqual([f.line for f in findings if f.rule == 'wildcard-cors'], [20000])

    def test_cors_zero_multiplier_is_empty(self) -> None:
        # A count of zero or less gives an empty value with no wildcard.
        for value in ('["*"] * 0', '["*" * 0]', '0 * ["*"]', '["*"] * False', '["*"] * -1',
                      '"*" * 0', '["a", "*" * 0]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        for value in ('["*"] * 1', '["*" * 1]', '"*" * 2', '["a"] * 0 + ["*"]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_codex_unary_plus_zero_repeat_count_is_empty(self) -> None:
        # +0 is UnaryOp(UAdd, Constant(0)) in the AST. Python evaluates it as
        # 0, so each value below is empty and holds no wildcard. Signed
        # counts are applied as Python applies them.
        for value in ('["*"] * +0', '+0 * ["*"]', '["*" * +0]', '"*" * +0', '["*"] * +False',
                      '["*"] * -+0', '["*"] * +-1', '["*" * -1]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        for value in ('["*"] * +1', '["*" * +1]', '[+True * "*"]', '["*"] * --1',
                      '[("a" * -1) + "*"]', '[("a" * +0) + "*"]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_codex_repeated_element_is_tested_as_one_string(self) -> None:
        # Starlette tests "*" in allow_origins: an element built by * is the
        # folded string, so "*" * 2 is "**", not the wildcard element.
        for value in ('["*" * 2]', '[2 * "*"]', '["a", "*" * 2]', '[("*" + "") * 3]',
                      '["**" * 1]', '["*" * n]', '["*" * 2 for _ in range(1)]', '{"*" * 2}'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
                self.check_line('allow_origins=' + value, 'wildcard-cors', False)
        for value in ('["*" * 1]', '[1 * "*"]', '["safe", ("*") * 1]', '[("*" + "") * 1]',
                      '["*" * 1 for _ in range(1)]', '"*" * 2', '2 * "*"', '[*("*" * 2)]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
                self.check_line('allow_origins=' + value, 'wildcard-cors', True)

    def test_codex_boolean_repeat_count_in_element(self) -> None:
        # Python counts True as 1 and False as 0, so "*" * True is the
        # wildcard element and "*" * False is the empty string.
        for value in ('["*" * True]', '[True * "*"]', '["safe", "*" * True]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        for value in ('["*" * False]', '[False * "*"]', '["**" * True]'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_codex_semicolonless_type_alias_ends_at_line(self) -> None:
        # A type alias with no semicolon ends at a line break after a
        # complete type, so a runtime object on the next line still guards.
        guard = '{ enableDnsRebindingProtection: true }'
        constructor = '\nnew SSEServerTransport("/m", res);'
        for alias in ('type T = string', 'type T = Foo<X>', "type T = 'a'", 'type T = "a" | "b"',
                      'type T = `a`', 'type T = A[]', 'type T = (A)', 'type T = { a: 1 }'):
            for runtime in ('export default ', 'const opts = '):
                with self.subTest(alias=alias, runtime=runtime):
                    self.check_file('x.ts', alias + '\n' + runtime + guard + constructor, 0)
        # An operator or type word before the break continues the alias.
        for alias in ('type F = () =>\n  ', 'type T = keyof\n  ', 'type T = A &\n  ',
                      'type T =\n  ', "type T = 'a' |\n  ", 'type T = A\n  | '):
            with self.subTest(alias=alias):
                self.check_file('x.ts', alias + guard + constructor, 1)

    def test_codex_multiline_cors_origin_after_long_string(self) -> None:
        # Codex r4800173271: a property longer than 65,536 characters must not
        # hide origin on a later line of the same cors call.
        pad = 'x' * 70000
        source = 'app.use(cors({\n  note: "' + pad + '",\n  origin: "*"\n}));\n'
        started = time.process_time()
        found = [f for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors']
        self.assertLess(time.process_time() - started, 1.0)
        self.assertEqual(len(found), 1, found)
        listed = 'app.use(cors({\n  note: "' + pad + '",\n  origin: allowList\n}));\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', listed)))

    def test_cors_multiline_options_object(self) -> None:
        # Formatter output puts the options on later lines.
        for path, source in (('x.ts', 'app.use(cors({\n  origin: "*"\n}));\n'),
                             ('x.js', 'app.use(\n  cors({\n    credentials: true,\n    origin: true,\n  })\n);\n'),
                             ('x.ts', 'app.use(cors(\n  {\n    ["origin"]: "*",\n  }\n));\n'),
                             ('x.mjs', 'app.use(cors\n  ({ origin: true }));\n'),
                             ('x.ts', 'app.use(cors(\n));\n'),
                             ('x.ts', 'app.use(cors({\r\n  origin: "\\x2a"\r\n}));\r\n')):
            with self.subTest(source=source):
                found = [f for f in classify_file(path, source) if f.rule == 'wildcard-cors']
                self.assertEqual(len(found), 1, found)
        for source in ('app.use(cors({\n  origin: allowList\n}));\n',
                       'app.use(cors({\n  origin: allowList,\n  meta: { origin: true },\n}));\n',
                       'app.use(cors({\n  origin: ["https://a.invalid"],\n  note: "origin: true",\n}));\n',
                       'notcors({\n  origin: true\n});\n',
                       # A nested call stands in the outer call as a value, so the outer is not empty.
                       'app.use(cors(\n  cors({\n    origin: allowList\n  })\n));\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))

    def test_cors_multiline_outer_call_past_nested_call(self) -> None:
        # The outer options keep their own top-level origin key after a nested cors call.
        for source in ('app.use(cors({ middleware: cors({origin: allowList}),\n  origin: "*" }));\n',
                       'app.use(cors({\n  middleware: cors({\n    origin: allowList\n  }),\n  origin: "*",\n}));\n',
                       'app.use(cors({ m: cors({\n origin: allowList\n}), origin: true }));\n',
                       'app.use(cors({\n  a: cors(), b: cors({x: 1}),\n  origin: true,\n}));\n'):
            with self.subTest(source=source):
                found = [f.line for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors']
                self.assertIn(1, found, found)
        # The inner wildcard is reported on its own line; the outer allow-list is not.
        source = 'app.use(cors({\n  m: cors({\n    origin: "*"\n  }),\n  origin: allowList,\n}));\n'
        self.assertEqual([f.line for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors'], [2])
        # A nested call that is not closed cuts the outer call there; only the inner is reported.
        source = 'app.use(cors({\n  m: cors({\n  origin: "*"\n'
        self.assertEqual([f.line for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors'], [2])
        # A cors call inside a string is text, not a nested call, and cuts the outer call.
        source = 'app.use(cors({\n  note: "cors(",\n  origin: allowList,\n}));\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))

    def test_cors_deeply_nested_multiline_calls_are_linear(self) -> None:
        # Each nested call is skipped in one step by every outer call.
        # Every level names its own origin, so no level keeps the default "*".
        # A fixed 5s cap on 20,000 calls failed at 5.08s on the public runner
        # (Codex r4801354041) while the findings were correct. Compare two
        # sizes: 4x input must stay well below quadratic growth.
        def elapsed(count: int) -> float:
            source = 'cors({ origin: allowList, m:\n' * count + '1' + '})' * count + '\n'
            started = time.process_time()
            findings = classify_file('x.ts', source)
            duration = time.process_time() - started
            self.assertFalse(any(f.rule == 'wildcard-cors' for f in findings))
            return duration

        small = elapsed(2000)
        large = elapsed(8000)
        self.assertLess(large, max(small * 8.0, small + 1.0))

    def test_js_cors_origins_with_other_strings_and_fallbacks(self) -> None:
        for source in ('allow_origins = ["*", "https://trusted.example"];',
                       'allow_origins = config.origins || ["*"];',
                       'allow_origins = config.origins ?? ["safe", "*"];',
                       'allow_origins = condition ? ["*"] : [];',
                       'allow_origins = ["*"] as string[];'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.js', source)))

    def test_js_hashbang_is_not_slash_ambiguity(self) -> None:
        for ending in ('\n', '\r\n', '\u2028', '\u2029'):
            source = '#!/usr/bin/env node' + ending + '// host="0.0.0.0"' + ending + 'new SSEServerTransport(); createMcpExpressApp()'
            with self.subTest(ending=repr(ending)):
                self.assertFalse(classify_file('x.js', source))
                self.check_file('x.js', '#!/usr/bin/env node' + ending + 'new SSEServerTransport()', 1)

    def test_cors_scalar_star_origin_python(self) -> None:
        # Starlette tests `"*" in allow_origins`; on a string that is a
        # substring test, so a scalar string with "*" allows every origin.
        for line in ('allow_origins="*"', "allow_origins='*'", 'allow_origins = "*"',
                     'CORSMiddleware(app, allow_origins="*")', 'allow_origins="https://*.example"',
                     'allow_origins="*" if dev else ["https://a"]', 'allow_origins=x or "*"'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)
                rules = [f.rule for f in classify_file('x.py', 'app.add_middleware(CORSMiddleware, ' + line.split('(app, ')[-1].rstrip(')') + ')\n')]
                self.assertIn('wildcard-cors', rules)
        for line in ('allow_origins="https://a.example"', 'allow_origins=[o for o in xs if o != "*"]',
                     'allow_origins=load("*")'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)
                self.assertNotIn('wildcard-cors', [f.rule for f in classify_file('x.py', line + '\n')])

    def test_cors_constructed_scalar_star_origin_python(self) -> None:
        # A statically constructed string keeps its literal "*" piece.
        for line in ('allow_origins=f"https://*.{domain}"', 'allow_origins="https://" + "*.example"',
                     'allow_origins="https://*.%s" % domain', 'allow_origins="https://*.{}".format(domain)',
                     'allow_origins=base + "*"', 'allow_origins=f"*" if dev else ["https://a"]'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)
                self.assertIn('wildcard-cors', [f.rule for f in classify_file('x.py', 'app.add_middleware(CORSMiddleware, ' + line + ')\n')])
        for line in ('allow_origins=f"https://{host}"', 'allow_origins="https://" + host',
                     'allow_origins=fmt % "*"', 'allow_origins=f"{pick(\'*\')}"', 'allow_origins=tpl.format("*")'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)
                self.assertNotIn('wildcard-cors', [f.rule for f in classify_file('x.py', 'app.add_middleware(CORSMiddleware, ' + line + ')\n')])

    def test_cors_format_template_consumed_star_python(self) -> None:
        # A "*" that a formatting template consumes (a %-width or precision,
        # a %(key) name, a str.format() field name) is not in the output.
        for line in ('allow_origins="%*s" % (5, "safe")', 'allow_origins="%.*s" % (3, "safe")',
                     'allow_origins="%-*.*s" % (5, 3, "safe")', 'allow_origins="%(*)s" % {"*": "safe"}',
                     'allow_origins="{0[*]}".format({"*": "safe"})', 'allow_origins="{x.*}".format(x=o)',
                     'allow_origins="{*}".format(**{"*": "safe"})',
                     'allow_origins="{0:{1[*]}}".format("safe", {"*": "s"})',
                     'allow_origins="{0:*9{1}}".format("x", ">")',
                     'allow_origins="{0:{1}*9}".format("x", "")',
                     'allow_origins="{0:{1}9*<2}".format("x", "")',
                     'allow_origins="%s" % "safe"',
                     'allow_origins="{0}".format("safe")',
                     'allow_origins="%*s" % ("*", "safe")'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)
                self.assertNotIn('wildcard-cors', [f.rule for f in classify_file('x.py', 'app.add_middleware(CORSMiddleware, ' + line + ')\n')])
        # A "*" that stays literal output, a "*" fill in a format spec, and a
        # template that does not parse still count. The looked-up spec
        # "{1[*]}>9" with value "*" is "*>9", so the result is padded with "*".
        for line in ('allow_origins="%s*" % ("a",)', 'allow_origins="%%*" % ()', 'allow_origins="%*s*" % (5, "a")',
                     'allow_origins="{0:{1[*]}>9}".format("x", {"*": "*"})',
                     'allow_origins="{}*".format(1)', 'allow_origins="{0:*>9}".format("x")',
                     'allow_origins="{0:*{1}9}".format("x", ">")',
                     'allow_origins="{0:*{1}9}".format("x", "^")',
                     'allow_origins="{0:{1}*<2}".format("x", "")',
                     'allow_origins="{0:{1}*>9}".format("x", "")',
                     'allow_origins="{0:{1}{2}*<3}".format("x", "", "")',
                     'allow_origins="{0:*^{1[*]}}".format("x", {"*": 5})',
                     'allow_origins="{0:*>{1[*]}}".format("x", {"*": 3})',
                     'allow_origins="{{*}}".format()', 'allow_origins="%q*" % d', 'allow_origins="{*".format(d)',
                     'allow_origins="%(*)s" % {"*": "*"}',
                     'allow_origins="{0[*]}".format({"*": "*"})',
                     'allow_origins="{*}".format(**{"*": "*"})',
                     'allow_origins="%s" % "*"',
                     'allow_origins="{0}".format("*")',
                     'allow_origins="{}".format("*")',
                     'allow_origins="%(*)s" % {"*": "https://*.example"}'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)
                self.assertIn('wildcard-cors', [f.rule for f in classify_file('x.py', 'app.add_middleware(CORSMiddleware, ' + line + ')\n')])

    def test_printf_flags_stay_inside_the_conversion(self) -> None:
        # Zero-pad and the alternate-form mark are flags, not output.
        # The flag class lists zero-pad first so this source is not a
        # private issue reference. A star width is still consumed.
        alt = "#"
        hidden = (
            'allow_origins="https://safe/%%%s010x" %% 1' % alt,
            'allow_origins="%%%s*s" %% (5, "safe")' % alt,
            'allow_origins="%%0%s10x" %% 1' % alt,
        )
        for line in hidden:
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)
        shown = 'allow_origins="https://*.example/%%%s010x" %% 1' % alt
        self.check_line(shown, 'wildcard-cors', True)

    def test_cors_deep_nested_format_spec_does_not_recurse(self) -> None:
        # About 1,000 nested replacement fields. The spec walk is a loop,
        # so one file does not abort the scan. A star in the innermost
        # field name is not output. A star fill at that spec is output.
        hidden = '{0:' * 1000 + '{1[*]}' + '}' * 1000
        source = 'allow_origins = "' + hidden + '".format(x)\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        shown = '{0:' * 1000 + '*>9' + '}' * 1000
        source = 'allow_origins = "' + shown + '".format(x)\n'
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_cors_nested_align_fill_and_linear_brace_match(self) -> None:
        # Codex r4808652282: a nested field can be the align sign, so the
        # character before it is still a fill (`*{1}9` becomes `*>9`).
        # Codex r4808652288: matching every suffix again is quadratic.
        # 8,000 nested fields are about 32 KiB and must stay under a second.
        import time
        line = 'allow_origins="{0:*{1}9}".format("x", ">")'
        self.check_line(line, 'wildcard-cors', True)
        # Codex r4808728417: an empty nested field leaves the later fill.
        line = 'allow_origins="{0:{1}*<2}".format("x", "")'
        self.check_line(line, 'wildcard-cors', True)
        hidden = '{0:' * 8000 + '{1[*]}' + '}' * 8000
        source = 'allow_origins = "' + hidden + '".format(x)\n'
        started = time.process_time()
        findings = classify_file('x.py', source)
        self.assertLess(time.process_time() - started, 1.0)
        self.assertFalse(any(item.rule == 'wildcard-cors' for item in findings))
        shown = '{0:' * 8000 + '*{1}9' + '}' * 8000
        source = 'allow_origins = "' + shown + '".format("x", ">")\n'
        started = time.process_time()
        findings = classify_file('x.py', source)
        self.assertLess(time.process_time() - started, 1.0)
        self.assertTrue(any(item.rule == 'wildcard-cors' for item in findings))

    def test_js_escaped_star_origin(self) -> None:
        for literal in (r'"\x2a"', r"'\u002a'", r'"\u{2a}"', r'"\*"', r'"\52"', '`\\x2a`', '"\\\n*"'):
            with self.subTest(literal=literal):
                rules = [(f.line, f.rule) for f in classify_file('x.js', 'app.use(cors({origin: ' + literal + '}))\nx = 1\n')]
                self.assertIn((1, 'wildcard-cors'), rules)
        # Decoding keeps other values masked and keeps line numbers intact.
        for literal in (r'"\x2b"', r'"\x2"', r'"a\x2a"'):
            with self.subTest(literal=literal):
                self.assertNotIn('wildcard-cors', [f.rule for f in classify_file('x.js', 'app.use(cors({origin: ' + literal + '}))\n')])
        source = 'const o = "\\\n*";\napp.use(cors({origin: "\\x2a"}))\n'
        self.assertIn((3, 'wildcard-cors'), [(f.line, f.rule) for f in classify_file('x.js', source)])
        # After slash ambiguity the raw fallback decodes escaped risk values too.
        for literal in (r'"\x2a"', r"'\u002a'", r'"\u{2a}"', r'"\52"', '`\\x2a`'):
            with self.subTest(literal=literal, after_slash=True):
                source = 'const n = 6 / 2;\napp.use(cors({origin: ' + literal + '}))\n'
                self.assertIn((2, 'wildcard-cors'), [(f.line, f.rule) for f in classify_file('x.js', source)])
        for literal in (r'"\x2b"', r'"\x2"', r'"a\x2a"', '`\\x2a${s}`'):
            with self.subTest(literal=literal, after_slash=True):
                source = 'const n = 6 / 2;\napp.use(cors({origin: ' + literal + '}))\n'
                self.assertNotIn('wildcard-cors', [f.rule for f in classify_file('x.js', source)])
        rules = [(f.line, f.rule) for f in classify_file('x.js', 'const n = 6 / 2;\nserver.listen(3000, "\\x30.0.0.0")\n')]
        self.assertIn((2, 'bind-all-default'), rules)

    def test_js_escaped_bind_host(self) -> None:
        rules = [f.rule for f in classify_file('x.js', 'server.listen(3000, "\\x30.0.0.0")\n')]
        self.assertIn('bind-all-default', rules)

    def test_cors_allow_origins_or_star(self) -> None:
        self.check_line('allow_origins=x or ["*"]', 'wildcard-cors', True)

    def test_cors_empty_call(self) -> None:
        self.check_line('cors()', 'wildcard-cors', True)

    def test_cors_empty_call_with_spaces(self) -> None:
        self.check_line('cors( \t )', 'wildcard-cors', True)

    def test_cors_empty_options(self) -> None:
        for line in ('cors({})', 'cors( { \t } )'):
            self.check_line(line, 'wildcard-cors', True)
        self.check_line('cors({origin: "https://example.invalid"})', 'wildcard-cors', False)

    def test_codex_empty_cors_object_through_ts_assertions(self) -> None:
        # Codex r4800803780: {} as CorsOptions and {}! are still cors({}) at runtime.
        for line in ('cors({} as CorsOptions)',
                     'cors({}!)',
                     'cors({} satisfies CorsOptions)',
                     'cors({} as unknown as CorsOptions)',
                     'cors(({} as CorsOptions))',
                     'cors(({})!)',
                     'cors(({ } as CorsOptions))',
                     'app.use(cors({} as CorsOptions))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        for line in ('cors({} as X && o)',
                     'cors({} != o)',
                     'cors({} as)',
                     'cors({ origin: allow } as CorsOptions)',
                     'cors({} as CorsOptions, extra)'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
        found = [f.line for f in classify_file(
            'x.ts', 'app.use(cors({\n} as CorsOptions));\n') if f.rule == 'wildcard-cors']
        self.assertEqual(found, [1])
        bang = [f.line for f in classify_file(
            'x.ts', 'app.use(cors({\n}!));\n') if f.rule == 'wildcard-cors']
        self.assertEqual(bang, [1])
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file(
            'x.py', 'cors({} as CorsOptions)\n')))

    def test_codex_deep_empty_cors_wrappers_do_not_abort(self) -> None:
        # Codex r4800958723: about 1000 nested ({})! wrappers must not raise.
        inner = '{}'
        for _ in range(1200):
            inner = '(' + inner + ')!'
        self.check_js_line('cors(' + inner + ')', 'wildcard-cors', True)
        found = [f.line for f in classify_file(
            'x.ts', 'app.use(cors(' + inner + '));\n') if f.rule == 'wildcard-cors']
        self.assertEqual(found, [1])
        dirty = '(' * 1200 + '{ origin: allow }' + ')' * 1200
        self.check_js_line('cors(' + dirty + ')', 'wildcard-cors', False)
        mixed = '(' * 40 + '{} as X && o' + ')' * 40
        self.check_js_line('cors(' + mixed + ')', 'wildcard-cors', False)

    def test_host_header_alternative_access(self) -> None:
        for expr in ('request.headers.host', 'request.headers.Host', 'req.headers["host"]', "req.headers['Host']"):
            self.check_line(expr + ' == "localhost"', 'host-header-as-peer', True)
        self.check_line('request.headers.hostname == "localhost"', 'host-header-as-peer', False)

    def test_host_header_express_accessors(self) -> None:
        # Express req.get() and req.header() read headers case-insensitively.
        for expr in ("req.get('host')", 'req.get("Host")', "req.header('HOST')",
                     "request.get('host')", 'request.header("host")', "req . get ( 'host' )"):
            with self.subTest(expr=expr):
                self.check_js_line(expr + " === 'localhost'", 'host-header-as-peer', True)
                self.assertTrue(any(f.rule == 'host-header-as-peer' for f in
                                    classify_file('x.ts', 'if (' + expr + " === 'localhost') {}\n")))
                self.assertTrue(any(f.rule == 'host-header-as-peer' for f in
                                    classify_file('x.js', 'if (' + expr.replace("'", '`') + ' === "localhost") {}\n')))
        for expr in ("req.get('hostname')", "req.get('x-host')", "myreq.get('host')",
                     "req.getter('host')", "req.get('host') === other"):
            with self.subTest(expr=expr):
                self.check_js_line(expr + (" === 'localhost'" if 'other' not in expr else ''),
                                   'host-header-as-peer', False)

    def test_express_host_accessor_is_js_only(self) -> None:
        # req.get('host') only reads the Host header in Express. In Python, req
        # is often a dict or app object, so the accessor is not a Host-header read.
        for line in ("if req.get('host') == 'localhost':", 'req.header("host") == "127.0.0.1"',
                     "request.get('Host') == 'localhost'"):
            with self.subTest(line=line):
                self.check_line(line, 'host-header-as-peer', False)
                self.assertFalse(any(f.rule == 'host-header-as-peer' for f in classify_file('app.py', line + '\n')))
        # The documented Python Host-header forms are still detected.
        self.check_line('request.headers.get("host") == "localhost"', 'host-header-as-peer', True)
        for path in ('x.js', 'x.mjs', 'x.cjs', 'x.ts', 'x.mts', 'x.cts'):
            with self.subTest(path=path):
                self.assertTrue(any(f.rule == 'host-header-as-peer' for f in
                                    classify_line(path, 1, "req.get('host') === 'localhost'")))

    def test_cors_origin_true_reflects_every_origin(self) -> None:
        for line in ('cors({origin: true})', 'cors({ origin : true, credentials: true })',
                     'app.use(cors({credentials: true, origin: true}))', 'cors({"origin": true})',
                     "cors({'origin': true})", 'cors ( { origin: true } )',
                     'app.use(cors({methods: ["GET", "POST"], origin: true}))',
                     'app.use(cors({meta: {origin: false}, origin: true}))',
                     'const m = {origin: true}; app.use(cors({origin: true}))',
                     'app.use(cors({origin: true'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', line + '\n')))
        for line in ('cors({origin: false})', 'cors({origin: trueOrigins})', 'cors({origin: true_list})',
                     'cors({origin: "https://example.invalid", credentials: true})', 'cfg = {origin: true}',
                     # origin: true outside the object passed to the matched cors call.
                     'const metadata = {origin: true}; app.use(cors({origin: allowList}));',
                     'app.use(cors({origin: allowList})); const metadata = {origin: true};',
                     'app.use(cors({origin: allowList, meta: {origin: true}}))',
                     'app.use(cors({origin: allowList, list: [{origin: true}]}))',
                     'app.use(cors({origin: allowList, note: "origin: true"}))',
                     'app.use(cors({origin: allowList, myorigin: true}))',
                     'app.use(cors(options), {origin: true})', 'notcors({origin: true})'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', line + '\n')))

    def test_cors_origin_true_only_in_javascript(self) -> None:
        # Python spells the boolean True, so origin and true are plain names
        # passed to some unrelated cors() helper, not npm cors options.
        for line in ('cors({origin: true})', 'result = cors({origin: true, credentials: true})',
                     'app.use(cors({"origin": true}))', 'cors(({origin: true}))'):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', line + '\n')))
                for path in ('x.js', 'x.mjs', 'x.cjs', 'x.ts', 'x.mts', 'x.cts'):
                    self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file(path, line + '\n')), path)
        source = 'app.use(cors({\n  origin: true,\n}))\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.js', source)))
        # The Python allow_origins and origin: "*" forms are still reported.
        self.check_line('cors({origin: "*"})', 'wildcard-cors', True)
        self.check_line('allow_origins=["*"]', 'wildcard-cors', True)

    def test_nullish_bind_default(self) -> None:
        self.check_line('process.env.HOST ?? "0.0.0.0"', 'bind-all-default', True)
        self.check_line('process.env.HOST ?? "127.0.0.1"', 'bind-all-default', False)

    def test_positional_listen_host(self) -> None:
        for line in ('server.listen(3000, "0.0.0.0")',
                     "app.listen(PORT, '::', callback)",
                     'server.listen(process.env.PORT, "0.0.0.0", ready)',
                     'server.listen("3000", "0.0.0.0")'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', True)
        self.check_line('server.listen(3000, "127.0.0.1")', 'bind-all-default', False)
        self.check_line('server.log(3000, "0.0.0.0")', 'bind-all-default', False)

    def test_cors_origin_single_quotes(self) -> None:
        self.check_line("cors({origin: '*'})", 'wildcard-cors', True)

    def test_cors_origin_double_quotes(self) -> None:
        self.check_line('cors({origin: "*"})', 'wildcard-cors', True)

    def test_cors_origin_before_call(self) -> None:
        self.check_line("origin: '*'; cors({origin: '*'})", 'wildcard-cors', True)
        self.check_line("origin: '*'; cors({})", 'wildcard-cors', True)

    def test_cors_explicit_origin_not_reported(self) -> None:
        self.check_line('cors({origin: "https://example.invalid"})', 'wildcard-cors', False)

    def test_cors_allow_origins_explicit_not_reported(self) -> None:
        self.check_line('allow_origins=["https://example.invalid"]', 'wildcard-cors', False)

    def test_cors_create_cors_identifier_not_reported(self) -> None:
        self.check_line('createCors()', 'wildcard-cors', False)

    def test_bind_os_getenv_host(self) -> None:
        self.check_line('os.getenv("HOST", "0.0.0.0")', 'bind-all-default', True)

    def test_bind_os_environ_get_host(self) -> None:
        for line in ('host = os.environ.get("HOST", "0.0.0.0")', "os.environ.get('HOST', '::')",
                     'os . environ . get ( "HOST" , default="0.0.0.0")', 'os.getenv("HOST", default="0.0.0.0")'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', True)
        for line in ('os.environ.get("HOST", "127.0.0.1")', 'os.environ.get("PORT", "0.0.0.0")',
                     'value = os.environ.get("HOST", "127.0.0.1"); note = "0.0.0.0"',
                     'value = os.environ.get("HOST", fallback); note = "::"',
                     "value = os.getenv('HOST', '127.0.0.1'); log('0.0.0.0')",
                     'value = os.environ.get("HOST", "0.0.0.0.example")'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', False)

    def test_cors_computed_literal_origin_key(self) -> None:
        for line in ('cors({["origin"]: "*"})', "cors({['origin']: '*'})", 'cors({[`origin`]: "*"})',
                     'cors({ [ "origin" ] : true })', 'app.use(cors({credentials: true, ["origin"]: true}))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        # A nested computed key or a computed non-literal key is not the top-level origin.
        for line in ('cors({meta: {["origin"]: "*"}, origin: allowList})', 'cors({[origin]: "*"})',
                     'cors({["origins"]: "*"})'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
        source = 'app.use(cors({["origin"]: "*"}))\nconst x = 1;\n'
        self.assertEqual([(f.line, f.rule) for f in classify_file('server.js', source)], [(1, 'wildcard-cors')])
        source = 'import os\nhost = os.environ.get("HOST", "0.0.0.0")\n'
        self.assertEqual([(f.line, f.rule) for f in classify_file('server.py', source)], [(2, 'bind-all-default')])

    def test_bind_process_env_host(self) -> None:
        self.check_line('process.env.HOST || "0.0.0.0"', 'bind-all-default', True)

    def test_bind_host_equals(self) -> None:
        self.check_line('host="0.0.0.0"', 'bind-all-default', True)

    def test_bind_host_colon(self) -> None:
        self.check_line("host: '0.0.0.0'", 'bind-all-default', True)

    def test_bind_argparse_default(self) -> None:
        self.check_line('host, default="0.0.0.0"', 'bind-all-default', True)

    def test_bind_ipv6_all(self) -> None:
        self.check_line('host="::"', 'bind-all-default', True)

    def test_bind_loopback_127_not_reported(self) -> None:
        self.check_line('host="127.0.0.1"', 'bind-all-default', False)

    def test_bind_ipv6_loopback_literal_not_reported(self) -> None:
        self.check_line('host="::1"', 'bind-all-default', False)

    def test_bind_hostname_identifier_not_reported(self) -> None:
        self.check_line('hostname="0.0.0.0"', 'bind-all-default', False)

    def test_host_tokens_split_across_lines_not_reported(self) -> None:
        self.assertEqual(classify_file("x.py", "req.hostname\n\"localhost\""), [])

    def test_node_listen_omitted_or_ambiguous_hosts(self) -> None:
        for source in ('server.listen(3000)', 'app.listen("3000", () => {})',
                       'server.listen(3000, function ready(){})', 'server.listen(3000, 128)',
                       'server.listen({port: 3000})', 'server.listen(3000, "")',
                       'server.listen?.(3000)', 'server.listen!(3000)',
                       'server["listen"](3000)', 'server[`listen`](3000)',
                       'server. /* comment */ listen(3000)',
                       'server.listen\n(3000)', 'server.listen\n\n(3000)',
                       'server.\nlisten(3000)', 'server[\n"listen"\n](3000)',
                       'server.listen\u2028\u2029(3000)',
                       'server.listen\n(3000, "0.0.0.0")'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('x.js', source)))
        for source in ('app.listen(PORT)', 'server.listen(PORT, callback)',
                       'server.listen(3000, host)', 'server.listen(PORT, () => {})',
                       'server.listen(options, "localhost")',
                       'server.listen("0x1234")', 'server.listen("1e3")',
                       'server.listen(" 3000 " )',
                       'server.listen(process.env.PORT || 3000)', 'server.listen({port: PORT, ...settings})',
                       'server.listen(3000, process.env.HOST || undefined)',
                       'server.listen({host: "localhost", ...settings, port: 3000})',
                       'server.listen({host: "localhost", host: maybeHost, port: 3000})',
                       'server.listen({path: undefined, ...settings})',
                       'server.listen({port: 3000, host})',
                       'server.listen({host: "localhost", host, port: 3000})', 'server.listen(`${PORT}`)',
                       'server.listen\n(3000, host)', 'server.listen\n(3000,\n"localhost")',
                       'const n = a / b; // app.listen(3000)'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'bind-host-uncertain' for f in classify_file('x.js', source)))
        for source in ('server.listen(3000, "127.0.0.1")',
                       'server.listen(3000, "localhost", callback)',
                       'server.listen\n(3000, "localhost")',
                       'server[\n"listen"\n](3000, "127.0.0.1")',
                       'server.listen({port: 3000, host: "localhost"})',
                       'server.listen("/tmp/example.sock")', '// app.listen(PORT)',
                       "const x = 'app.listen(PORT)';"):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule in ('bind-all-default', 'bind-host-uncertain') for f in classify_file('x.js', source)))

    def test_digit_string_listen_is_tcp_port_not_ipc_path(self) -> None:
        # Node's net module uses a string as an IPC path only when
        # Number(value) >= 0 is false, so "3000" is TCP port 3000.
        for source in ('server.listen("3000")', "server.listen('3000')",
                       'server.listen(`3000`)', 'server.listen("3000", () => {})'):
            with self.subTest(source=source):
                rules = [f.rule for f in classify_file('x.js', source)]
                self.assertIn('bind-all-default', rules)
        for source in ('server.listen("/tmp/3000")', 'server.listen("./3000")'):
            with self.subTest(source=source):
                rules = [f.rule for f in classify_file('x.js', source)]
                self.assertNotIn('bind-all-default', rules)
                self.assertNotIn('bind-host-uncertain', rules)

    def test_multiline_listen_proves_only_the_matched_call(self) -> None:
        source = 'a.listen\n(3000, "localhost"); b.listen(4000);'
        findings = [f for f in classify_file('x.js', source) if f.rule.startswith('bind-')]
        self.assertEqual([(f.line, f.rule) for f in findings], [(2, 'bind-all-default')])
        source = 'server.listen\n({host: "localhost"} && options)'
        self.assertTrue(any(f.rule == 'bind-host-uncertain' for f in classify_file('x.js', source)))
        source = 'server.listen({host: "localhost"} && options)'
        self.assertTrue(any(f.rule == 'bind-host-uncertain' for f in classify_file('x.js', source)))

    def test_js_risk_examples_in_comments_and_strings_are_ignored(self) -> None:
        examples = ('// host="0.0.0.0"', '/* cors({origin: "*"}) */',
                    '''const s = 'cors({origin: "*"})';''',
                    '''const s = 'req.hostname == "localhost"';''',
                    'const s = `host="0.0.0.0"`;')
        for source in examples:
            with self.subTest(source=source):
                self.assertEqual(classify_file('x.ts', source), [])

    def test_masked_arguments_do_not_create_empty_cors_calls(self) -> None:
        for source in ('cors("restricted");', "cors('restricted');", 'cors(`restricted`);',
                       'cors("");', 'cors({origin: "restricted"});'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', 'cors();')))

    def test_host_header_loopback_with_port(self) -> None:
        for path, source in (('x.js', 'req.headers.host === "localhost:3000";'),
                             ('x.js', 'request.headers["Host"] === "127.0.0.1:80";'),
                             ('x.js', 'req.headers.host === `[::1]:3000`;'),
                             ('x.js', 'const n = a / b;\nreq.headers.host === `localhost:3000`;'),
                             ('x.py', 'req.headers["hOsT"] == "localhost:3000"'),
                             ('x.py', 'request.headers.get("host")in ["localhost"]'),
                             ('x.js', 'request.headers["host"]in ["localhost"];')):
            with self.subTest(path=path, source=source):
                self.assertTrue(any(f.rule == 'host-header-as-peer' for f in classify_file(path, source)))
        self.assertFalse(any(f.rule == 'host-header-as-peer' for f in classify_file('x.js', 'req.headers.host === "localhost.example:3000";')))

    def test_risk_identifiers_respect_language_boundaries(self) -> None:
        for path, source in (('x.js', '$host="0.0.0.0";'), ('x.js', 'écors();'),
                             ('x.js', 'a\u0301host="::";'), ('x.js', 'x\u200chost="::";'),
                             ('x.js', 'cors({$origin: "*", origin: allowList});'),
                             ('x.js', 'const x = {host: value, $default: "0.0.0.0"};'),
                             ('x.py', 'éhost="0.0.0.0"'), ('x.py', 'écors()'),
                             ('x.py', 'host\u0301="::"')):
            with self.subTest(path=path, source=source):
                self.assertFalse(any(f.rule in ('bind-all-default', 'wildcard-cors')
                                     for f in classify_file(path, source)))
        for path, source in (('x.js', 'host="0.0.0.0";'), ('x.py', 'host="0.0.0.0"'),
                             ('x.js', 'cors();'), ('x.py', 'cors()')):
            with self.subTest(path=path, source=source):
                self.assertTrue(any(f.rule in ('bind-all-default', 'wildcard-cors')
                                    for f in classify_file(path, source)))

    def test_python_code_lines_ignore_comments_and_strings(self) -> None:
        for source in ('# cors()\n', '"""host=\"0.0.0.0\" example"""\n',
                       'note = "cors()"\n', "note = 'host=\"0.0.0.0\"'\n",
                       'cors("safe")\n', 'allow_origins=("safe" "*",)\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule in ('bind-all-default', 'wildcard-cors', 'host-header-as-peer')
                                     for f in classify_file('x.py', source)))
        for source, rule in (('HOST = "0.0.0.0"\n', 'bind-all-default'),
                             ('parser.add_argument("--host", default="0.0.0.0")\n', 'bind-all-default'),
                             ('allow_origins=("safe", "*")\n', 'wildcard-cors'),
                             ('allow_origins=("safe" "other", "*")\n', 'wildcard-cors'),
                             ('host = "::"\n', 'bind-all-default'),
                             ('allow_origins=["safe", "*"]\n', 'wildcard-cors'),
                             ('req.headers["host"] == "localhost"\n', 'host-header-as-peer'),
                             ('req.headers["hOsT"] == "localhost"\n', 'host-header-as-peer')):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == rule for f in classify_file('x.py', source)))

    def test_js_constant_template_risk_literals(self) -> None:
        cases = (('const host = `0.0.0.0`;', 'bind-all-default'),
                 ('req.hostname === `localhost`;', 'host-header-as-peer'),
                 ('cors({origin: `*`});', 'wildcard-cors'),
                 ('allow_origins = [`*`, "safe"];', 'wildcard-cors'),
                 ('server.listen(3000, `::`);', 'bind-all-default'),
                 ('server.listen(`3000`, `::`);', 'bind-all-default'),
                 ('server.listen(3000, ``);', 'bind-all-default'))
        for source, rule in cases:
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == rule for f in classify_file('x.js', source)))
        for source, rule in cases:
            with self.subTest(source=source, after_slash=True):
                self.assertTrue(any(f.rule == rule for f in classify_file('x.js', 'const x = 1 / 2;\n' + source)))
        for source in ('// const host = `0.0.0.0`;',
                       'const note = "host = `0.0.0.0`";',
                       'const host = `0.0.0.${suffix}`;',
                       'cors({origin: `*${suffix}`});'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule in ('bind-all-default', 'wildcard-cors')
                                     for f in classify_file('x.js', source)))

    def test_js_active_risk_literals_remain_visible(self) -> None:
        examples = (('const host = "0.0.0.0";', 'bind-all-default'),
                    ('app.listen("3000", "::");', 'bind-all-default'),
                    ('cors({origin: "*"});', 'wildcard-cors'),
                    ('allow_origins = ["*"];', 'wildcard-cors'),
                    ('req.hostname == "localhost";', 'host-header-as-peer'),
                    ('request.headers["Host"] == "127.0.0.1";', 'host-header-as-peer'),
                    ('const x = `${req.hostname == "localhost"}`;', 'host-header-as-peer'))
        for source, rule in examples:
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == rule for f in classify_file('x.ts', source)))

    def test_js_slash_ambiguity_keeps_raw_risk_detection(self) -> None:
        source = 'const x = class extends mixin({}) {} / 2; host="0.0.0.0";'
        self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('x.ts', source)))
        source = 'const x = 1 / 2; // host="0.0.0.0"'
        self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('x.ts', source)))

    def test_transport_constructor_split_before_parenthesis(self) -> None:
        # A line break may sit between the constructor name and "(".
        for name in ('StreamableHTTPServerTransport', 'SSEServerTransport'):
            for gap in ('\n', '\r\n', '\u2028', '\u2029', ' \n\t', '\n// note\n', '\n/* note */\n'):
                with self.subTest(name=name, gap=gap):
                    self.check_file('x.ts', 'new ' + name + gap + '({})', 1)
        self.check_file('x.ts', 'new SSEServerTransport\n()\nnew StreamableHTTPServerTransport\n()', 2)
        self.check_file('x.ts', 'new StreamableHTTPServerTransport\n({ enableDnsRebindingProtection: true })', 0)
        self.check_file('x.ts', 'new StreamableHTTPServerTransport\n({})\ncreateMcpExpressApp(', 0)
        self.check_file('x.ts', 'new StreamableHTTPServerTransport\n"not"\n(', 0)
        self.check_file('x.ts', 'new StreamableHTTPServerTransport\n`not`\n(', 0)
        self.check_file('x.ts', 'const s = "StreamableHTTPServerTransport\\n(";', 0)
        self.check_file('x.ts', 'new NotStreamableHTTPServerTransport\n({})', 0)
        self.check_file('x.py', 'new StreamableHTTPServerTransport\n({})', 0)
        self.check_file('x.ts', 'new StreamableHTTPServerTransport({})', 1)

    def test_split_constructor_block_comment_stays_linear(self) -> None:
        # Many names and nested-looking /* markers share one closing */.
        # The gap walk must reuse one comment index instead of scanning
        # to that close from every name.
        text = 'const re = /a/;\n/*' + ('StreamableHTTPServerTransport /*' * 20000) + '*/\n'
        started = time.process_time()
        classify_file('x.ts', text)
        self.assertLess(time.process_time() - started, 2.0)

    def test_transport_streamable_without_guard(self) -> None:
        self.check_file('x.ts', 'StreamableHTTPServerTransport(', 1)

    def test_transport_sse_without_guard(self) -> None:
        self.check_file('x.js', 'SSEServerTransport(', 1)

    def test_transport_streamable_with_enable_true_same_file(self) -> None:
        self.check_file('x.ts', 'StreamableHTTPServerTransport(\nenableDnsRebindingProtection: true', 0)

    def test_codex_label_and_conditional_are_not_rebinding_guards(self) -> None:
        # A label or a semicolonless conditional is not an object option.
        transport = 'new StreamableHTTPServerTransport({});\n'
        for tail in ('enableDnsRebindingProtection: true',
                     'enableDnsRebindingProtection:\ntrue',
                     'flag ? enableDnsRebindingProtection: true',
                     'flag\n? enableDnsRebindingProtection\n: true',
                     'if (ready) enableDnsRebindingProtection: true',
                     'function f() {\n  enableDnsRebindingProtection: true\n}'):
            with self.subTest(tail=tail):
                self.check_file('x.ts', transport + tail, 1)
        for source in ('new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true })',
                       'const opts = { enableDnsRebindingProtection: true };\nnew StreamableHTTPServerTransport({});',
                       'f(cond ? a : { enableDnsRebindingProtection: true });\nnew StreamableHTTPServerTransport({});',
                       'const o = { a: 1, enableDnsRebindingProtection: true };\nnew SSEServerTransport("/m", res);'):
            with self.subTest(source=source):
                self.check_file('x.ts', source, 0)

    def test_codex_quoted_host_key_is_a_complete_bind(self) -> None:
        hits = (('x.py', 'uvicorn.run(app, **{"host": "0.0.0.0"})'),
                ('x.py', "uvicorn.run(app, **{'host': '0.0.0.0'})"),
                ('x.py', 'uvicorn.run(app, **{"HOST": "::"})'),
                ('x.py', 'cfg = {r"host": "0.0.0.0"}'),
                ('x.js', '{"host": "0.0.0.0"}'),
                ('x.ts', "{'host': '::'}"),
                ('x.js', '{"HOST": "0.0.0.0"}'),
                ('x.js', 'listen({ "host" : "0.0.0.0" })'))
        for path, source in hits:
            with self.subTest(path=path, source=source):
                self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file(path, source)))
        misses = (('x.py', 'uvicorn.run(app, **{"host": "0.0.0.0" + suffix})'),
                  ('x.js', '{"hostname": "0.0.0.0"}'),
                  ('x.js', '{"host": safe}'),
                  ('x.py', 'note = "{\\"host\\": \\"0.0.0.0\\"}"'),
                  ('x.js', 'const note = "{\\"host\\": \\"0.0.0.0\\"}";'))
        for path, source in misses:
            with self.subTest(path=path, source=source):
                self.assertFalse(any(f.rule == 'bind-all-default' for f in classify_file(path, source)))

    def test_codex_quoted_host_key_in_erased_type_is_not_a_bind(self) -> None:
        # A quoted property in an erased TypeScript type binds no socket.
        for source in ('type Options = { "host": "0.0.0.0" }\n',
                       "interface Options { 'host': '::' }\n",
                       'type Options = { "HOST": "0.0.0.0" }\n',
                       "function start(opts: { 'HOST': '0.0.0.0' }) {}\n",
                       'interface Options {\n  "host": "0.0.0.0";\n}\n',
                       'let config: { "host": "0.0.0.0" } = { "host": "127.0.0.1" };\n'):
            for path in ('x.ts', 'x.mts', 'x.cts'):
                with self.subTest(source=source, path=path):
                    self.assertEqual(self.bind_lines(path, source), [])
        # The initializer after an erased quoted annotation is still runtime code.
        for source in ('function start(opts: { "host": "::" } = { "host": "0.0.0.0" }) {}\n',
                       'const opts: { "host": "::" } = { "host": "0.0.0.0" };\n',
                       'type T = { "host": "::" }; const o = { "host": "0.0.0.0" };\n'):
            with self.subTest(source=source):
                self.assertEqual(self.bind_lines('x.ts', source), [1])
        # JavaScript has no erased types, so the same text still binds.
        self.assertEqual(self.bind_lines('x.js', 'type Options = { "host": "0.0.0.0" }\n'), [1])

    def test_transport_with_host_header_validation_same_file(self) -> None:
        self.check_file('x.ts', 'StreamableHTTPServerTransport(\nhostHeaderValidation(', 0)

    def test_transport_with_create_mcp_express_app_same_file(self) -> None:
        self.check_file('x.ts', 'StreamableHTTPServerTransport(\ncreateMcpExpressApp(', 0)

    def test_transport_guard_declaration_is_not_a_guard(self) -> None:
        # Declaring a function or method with a guard name does not call it.
        for decl in ('function createMcpExpressApp() {}',
                     'async function hostHeaderValidation(opts) { return opts; }',
                     'function* createMcpExpressApp() {}',
                     'export function hostHeaderValidation(a: string): void {}',
                     'declare function createMcpExpressApp(): App;',
                     'class A {\n  createMcpExpressApp() {\n    return 1;\n  }\n}',
                     'class A { static async hostHeaderValidation(x) {} }',
                     'class A { private hostHeaderValidation(x: Req): boolean { return true; } }',
                     'interface Guard {\n  hostHeaderValidation(opts: O): Handler;\n}',
                     'const o = { a: 1, createMcpExpressApp() { return app; } };'):
            with self.subTest(decl=decl):
                self.check_file('x.ts', decl + '\nnew StreamableHTTPServerTransport({});', 1)

    def test_codex_semicolonless_member_declaration_is_not_a_guard(self) -> None:
        # A member after a semicolonless member or class field starts on a
        # new line; it is still a declaration, not a guard call.
        for decl in ('interface Guard {\n  other(): void\n  hostHeaderValidation(): Handler\n}',
                     'class A {\n  x = 1\n  createMcpExpressApp() { return app; }\n}',
                     'type T = {\n  a: string\n  hostHeaderValidation(o: O): Handler\n}',
                     'class A {\n  x = 1\n  static async createMcpExpressApp() {}\n}'):
            with self.subTest(decl=decl):
                self.check_file('x.ts', decl + '\nnew StreamableHTTPServerTransport({});', 1)

    def test_codex_typescript_type_property_is_not_a_guard(self) -> None:
        # A guard-shaped property in a TypeScript type is erased at runtime.
        # It configures nothing, so a later unprotected transport is reported.
        for decl in ('interface Options { enableDnsRebindingProtection: true }',
                     'type Opts = { enableDnsRebindingProtection: true }',
                     'export interface Options extends A, B<{ x: 1 }> {\n  enableDnsRebindingProtection: true;\n}',
                     'interface Outer { inner: { enableDnsRebindingProtection: true } }',
                     'type Opts = Base & {\n  enableDnsRebindingProtection: true\n}',
                     'type Opts =\n  | A\n  | { enableDnsRebindingProtection: true };',
                     'type Opts<T = string> = { list: Array<{ enableDnsRebindingProtection: true }> }',
                     'declare const opts: { enableDnsRebindingProtection: true };',
                     'const opts: { enableDnsRebindingProtection: true } = load();',
                     'let m: Map<string, { enableDnsRebindingProtection: true }> = new Map();',
                     'function f(opts: { enableDnsRebindingProtection: true }) { return opts; }',
                     'const f = (a: number, opts?: { enableDnsRebindingProtection: true }) => a;',
                     'function f(): { enableDnsRebindingProtection: true } { return load(); }',
                     'const f = (): { enableDnsRebindingProtection: true } => load();',
                     'class A {\n  private opts?: { enableDnsRebindingProtection: true }\n}',
                     'class A {\n  get opts(): { enableDnsRebindingProtection: true } { return load(); }\n}',
                     'const o = load() as { enableDnsRebindingProtection: true };',
                     'const o = load() satisfies Partial<{ enableDnsRebindingProtection: true }>;',
                     'function g<T extends { enableDnsRebindingProtection: true }>(t: T) {}'):
            for constructor in ('new SSEServerTransport("/m", res);', 'new StreamableHTTPServerTransport({});'):
                with self.subTest(decl=decl, constructor=constructor):
                    self.check_file('x.ts', decl + '\n' + constructor, 1)
        # A runtime object literal with the option still guards, also next to
        # a type with the same property or after an unrelated type.
        for source in ('interface Options { enableDnsRebindingProtection: true }\n'
                       'new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true });',
                       'const opts: Options = { enableDnsRebindingProtection: true };',
                       'const opts: { enableDnsRebindingProtection: true } = { enableDnsRebindingProtection: true };',
                       'type T = string;\nconst opts = { enableDnsRebindingProtection: true };',
                       'interface I { a: string }\nconst opts = { enableDnsRebindingProtection: true };',
                       'interface I { a: string }\nclass C {\n  opts = { enableDnsRebindingProtection: true }\n}',
                       'type A = { a: 1 }\nnew SSEServerTransport({ enableDnsRebindingProtection: true });',
                       'const o = { inner: { enableDnsRebindingProtection: true } };',
                       'f(cond ? a : { enableDnsRebindingProtection: true });',
                       'const o = cond ? a : { enableDnsRebindingProtection: true };',
                       'const o = base || { enableDnsRebindingProtection: true };',
                       'function make() { return { enableDnsRebindingProtection: true }; }',
                       'const make = (): Opts => ({ enableDnsRebindingProtection: true });',
                       'const o = { ["enableDnsRebindingProtection"]: true };',
                       'class A {\n  make() { return { enableDnsRebindingProtection: true }; }\n}',
                       'new StreamableHTTPServerTransport({ ...base, enableDnsRebindingProtection: true });'):
            with self.subTest(source=source):
                self.check_file('x.ts', source + '\nnew StreamableHTTPServerTransport({});', 0)

    def test_codex_typescript_type_property_edge_cases(self) -> None:
        # A computed or quoted key in a type is still a type property, and the
        # bracket left by a masked computed key does not break later scopes.
        for decl in ('interface Options { ["enableDnsRebindingProtection"]: true }',
                     "type Opts = { 'enableDnsRebindingProtection': true }",
                     'interface A { ["enableDnsRebindingProtection"]: true }\ninterface B { enableDnsRebindingProtection: true }',
                     'class A {\n  @Input() opts: { enableDnsRebindingProtection: true }\n}',
                     'type A = { a: 1 }\ntype B = { enableDnsRebindingProtection: true }'):
            with self.subTest(decl=decl):
                self.check_file('x.ts', decl + '\nnew SSEServerTransport("/m", res);', 1)
        for source in ('interface A { ["enableDnsRebindingProtection"]: true }\n'
                       'const o = { enableDnsRebindingProtection: true };',
                       'const o = cond ? a > (b) : { enableDnsRebindingProtection: true };',
                       'switch (k) { case 1: { enableDnsRebindingProtection: true } }',
                       'const o = { m(): Opts { return { enableDnsRebindingProtection: true }; } };'):
            with self.subTest(source=source):
                self.check_file('x.ts', source + '\nnew SSEServerTransport("/m", res);', 0)

    def test_codex_many_type_properties_stay_linear(self) -> None:
        # Each type is judged once and its head walk stops at the previous
        # statement, so a large semicolonless file of types stays fast.
        source = 'type T = { enableDnsRebindingProtection: true }\n' * 20000 + 'new SSEServerTransport("/m", res);\n'
        started = time.process_time()
        findings = classify_file('x.ts', source)
        self.assertLess(time.process_time() - started, 5.0)
        self.assertEqual([f.line for f in findings if f.rule == 'transport-without-guard'], [20001])

    def test_codex_call_followed_by_block_statement_still_guards(self) -> None:
        # With automatic semicolon insertion a call can be followed by an
        # independent block statement. Outside a class body or object
        # literal that is a call, not a method declaration.
        for call in ('createMcpExpressApp()\n{\n  setup();\n}',
                     'function main() {\n  createMcpExpressApp()\n  { setup(); }\n}',
                     'if (ok) {\n  hostHeaderValidation(opts)\n  { setup(); }\n}',
                     'const f = () => {\n  createMcpExpressApp()\n  {}\n}',
                     'try {\n  createMcpExpressApp()\n  {}\n} finally {}'):
            with self.subTest(call=call):
                self.check_file('x.js', call + '\nnew StreamableHTTPServerTransport({});', 0)

    def test_codex_call_in_static_or_labeled_block_still_guards(self) -> None:
        # A class static block and a labeled block are statement blocks, so
        # "name()" followed by a block there is a call, not a method.
        for call in ('class A { static { createMcpExpressApp()\n{} } }',
                     'outer: { createMcpExpressApp()\n{} }',
                     'function f() {\n  outer: {\n    hostHeaderValidation(opts)\n    {}\n  }\n}',
                     'switch (x) { default: { createMcpExpressApp()\n{} } }',
                     'setup()\nouter: { createMcpExpressApp()\n{} }',
                     'a: b: { createMcpExpressApp()\n{} }',
                     'class A { static { outer: { createMcpExpressApp()\n{} } } }',
                     'if (cond) noop(); else outer: { createMcpExpressApp()\n{} }',
                     'do outer: { createMcpExpressApp()\n{} } while (false);'):
            with self.subTest(call=call):
                self.check_file('x.js', call + '\nnew StreamableHTTPServerTransport({});', 0)
        # A key, a ternary branch or a typed member before "{" is not a
        # label, so a method or member signature there stays a declaration.
        for decl in ('const o = { a: { createMcpExpressApp() {} } };',
                     'const o = c ? a : { createMcpExpressApp() {} };',
                     'foo({ a: { createMcpExpressApp() {} } });',
                     'interface I { a: string; b: { createMcpExpressApp(): App } }',
                     'type T = {\n  a: string\n  b: { createMcpExpressApp(): App }\n}',
                     'let x: { createMcpExpressApp(): App };',
                     'class A { x = 1; b: { createMcpExpressApp(): void } }',
                     'class A { static createMcpExpressApp() {} }',
                     'type F = () => { a: { createMcpExpressApp(): App } }',
                     'type F = () => { createMcpExpressApp(): App }',
                     'type F = [() => { createMcpExpressApp(): App }]',
                     'type F = [string, () => { a: { createMcpExpressApp(): App } }]',
                     'type F = [fn: () => { createMcpExpressApp(): App }]',
                     'type F = [[() => { createMcpExpressApp(): App }]]',
                     'type F = [{ enableDnsRebindingProtection: true }]',
                     'const f: [() => { createMcpExpressApp(): App }] = impl;',
                     'interface I { (): [() => { createMcpExpressApp(): App }] }',
                     'const f: () => { a: { createMcpExpressApp(): App } } = impl;',
                     'function g(cb: () => { a: { createMcpExpressApp(): App } }) {}',
                     'interface I { f: () => { a: { createMcpExpressApp(): App } } }',
                     'class C { f: () => { a: { createMcpExpressApp(): App } } }',
                     'const f = x as () => { a: { createMcpExpressApp(): App } };',
                     'type F = (() => { a: { createMcpExpressApp(): App } }) | null;',
                     'const f: <T>(x: T) => { a: { createMcpExpressApp(): App } } = impl;',
                     'const f: new () => { a: { createMcpExpressApp(): App } } = impl;',
                     'const f: () => () => { a: { createMcpExpressApp(): App } } = impl;',
                     'const f = (x: number): (() => { a: { createMcpExpressApp(): App } }) => impl;',
                     'const f: () => { enableDnsRebindingProtection: true } = impl;'):
            with self.subTest(decl=decl):
                self.check_file('x.ts', decl + '\nnew StreamableHTTPServerTransport({});', 1)
        # Runtime arrow functions with labeled blocks still execute calls.
        for call in ('const f = () => { outer: { createMcpExpressApp()\n{} } };',
                     'const o = { f: () => { outer: { createMcpExpressApp()\n{} } } };',
                     'const arr = [() => { outer: { createMcpExpressApp()\n{} } }];',
                     'const f = (x: number): (Foo) => { outer: { createMcpExpressApp()\n{} } };',
                     'const f = (a: number) => (b: number) => { outer: { createMcpExpressApp()\n{} } };',
                     "type T = 'a'\n() => { outer: { createMcpExpressApp()\n{} } }"):
            with self.subTest(call=call):
                self.check_file('x.ts', call + '\nnew StreamableHTTPServerTransport({});', 0)

    def test_codex_deep_label_chain_stays_iterative(self) -> None:
        source = 'x = ' + '{a: ' * 3000 + '{ createMcpExpressApp() {} }' + '}' * 3000
        started = time.process_time()
        self.check_file('x.js', source + '\nnew StreamableHTTPServerTransport({});', 1)
        self.assertLess(time.process_time() - started, 5.0)

    def test_codex_scalar_string_repetition_is_one_value(self) -> None:
        # "*" * 0 and "*" * -1 are the empty string, which has no "*".
        for value in ('"*" * 0', '"*" * -1', '"*" * -2', '-1 * "*"', '["*" * 0]', '["*" * -1]',
                      '"*" * False', '("*" * 2) * 0'):
            with self.subTest(value=value):
                source = 'allow_origins = {}\n'.format(value)
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))

    def test_transport_guard_calls_still_guard(self) -> None:
        for call in ('const app = createMcpExpressApp();',
                     'app.use(hostHeaderValidation(["localhost"]));',
                     'if (createMcpExpressApp()) {}',
                     'return hostHeaderValidation(opts);',
                     'const app = cond ? createMcpExpressApp() : other;',
                     'function setup() { createMcpExpressApp(); }',
                     'createMcpExpressApp(\n'):
            with self.subTest(call=call):
                self.check_file('x.ts', call + '\nnew StreamableHTTPServerTransport({});', 0)

    def test_transport_and_guard_names_need_identifier_boundary(self) -> None:
        for prefix in ('not_', '$', 'é', 'a\u0301', 'a\u200c'):
            for guard in ('enableDnsRebindingProtection: true', 'hostHeaderValidation()', 'createMcpExpressApp()'):
                with self.subTest(prefix=prefix, guard=guard):
                    self.check_file('x.js', 'new SSEServerTransport();\n' + prefix + guard, 1)
            for constructor in ('SSEServerTransport', 'StreamableHTTPServerTransport'):
                with self.subTest(prefix=prefix, constructor=constructor):
                    self.check_file('x.js', 'new ' + prefix + constructor + '()', 0)
        self.check_file('x.js', 'new sdk.SSEServerTransport(); sdk.createMcpExpressApp()', 0)
        self.check_file('x.js', 'new sdk.SSEServerTransport()', 1)

    def test_transport_constructor_in_comments_and_strings_is_ignored(self) -> None:
        cases = ('// new SSEServerTransport(', '/* new SSEServerTransport( */',
                 'const x = "new SSEServerTransport(";',
                 "const x = 'new SSEServerTransport(';", 'const x = `new SSEServerTransport(`;',
                 r'const pattern = /SSEServerTransport(x)/;')
        for source in cases:
            with self.subTest(source=source):
                self.check_file('x.ts', source, 0)
        self.check_file('x.ts', 'const x = `ignore ${new SSEServerTransport()}`;', 1)
        self.check_file('x.ts', '/* SSEServerTransport(\n */\nnew SSEServerTransport()', 1)
        self.check_file('x.ts', 'new SSEServerTransport() // StreamableHTTPServerTransport(', 1)
        for separator in ('\u2028', '\u2029'):
            self.check_file('x.ts', '// comment' + separator + 'new SSEServerTransport()', 1)
        self.check_file('x.ts', 'const s = "a\x85b";\nnew SSEServerTransport()', 1)

    def test_constructor_after_generator_expression_division_is_detected(self) -> None:
        for declaration in ('const x = function* () {} / 2;',
                            'const x = function *named() {} / 2;',
                            'const x = function*named() {} / 2;',
                            'const x = async function* () {} / 2;'):
            with self.subTest(declaration=declaration):
                self.check_file('x.ts', declaration + '\nnew SSEServerTransport()', 1)
                self.check_file('x.ts', declaration + ' new SSEServerTransport()', 1)
        self.check_file('x.ts', r'function* named() {} /SSEServerTransport\(/;', 0)

    def test_ambiguous_slash_cannot_hide_transport_or_guard(self) -> None:
        cases = (
            'const x = class extends mixin({}) {} / 2; new SSEServerTransport();',
            'const x = function*named() {} / 2; new SSEServerTransport();',
            'const s = "SSEServerTransport("; const x = class extends mixin({}) {} / 2; new SSEServerTransport();',
            'new SSEServerTransport(); const x = class extends mixin({}) {} / 2; createMcpExpressApp();',
        )
        for source in cases:
            with self.subTest(source=source):
                findings = classify_file('x.ts', source)
                self.assertTrue(any(f.rule in ('transport-without-guard', 'transport-analysis-uncertain') for f in findings))
        findings = classify_file('x.ts', r'const pattern = /SSEServerTransport(x)/;')
        self.assertTrue(any(f.rule == 'transport-analysis-uncertain' for f in findings))
        self.assertFalse(classify_file('x.ts', 'const note = "SSEServerTransport(";'))

    def test_constructor_after_class_heritage_call_is_detected(self) -> None:
        for declaration in ('const x = class extends mixin(Base) {} / 2;',
                            'const x = class Named extends ns.mixin(Base) {} / 2;',
                            'const x = class extends (flag ? Left : Right) {} / 2;'):
            with self.subTest(declaration=declaration):
                self.check_file('x.ts', declaration + ' new SSEServerTransport()', 1)
                self.check_file('x.ts', declaration + '\nnew SSEServerTransport()', 1)

    def test_regex_after_jump_cannot_suppress_transport_finding(self) -> None:
        for word in ('break', 'continue'):
            source = 'while (true) { ' + word + '\n/createMcpExpressApp()/; }\nnew SSEServerTransport();'
            with self.subTest(word=word):
                self.assertTrue(any(f.rule in ('transport-without-guard', 'transport-analysis-uncertain')
                                    for f in classify_file('x.js', source)))

    def test_transport_guard_in_comments_or_string_does_not_count(self) -> None:
        for decoy in ('// enableDnsRebindingProtection: true',
                      '/*\nhostHeaderValidation(\n*/',
                      'const note = "createMcpExpressApp(";'):
            with self.subTest(decoy=decoy):
                self.check_file('x.ts', 'StreamableHTTPServerTransport({});\n' + decoy, 1)

    def test_transport_comment_markers_in_string_do_not_mask_guard(self) -> None:
        self.check_file('x.ts', 'const url = "http://example";\nStreamableHTTPServerTransport(\nenableDnsRebindingProtection: true', 0)

    def test_transport_regex_literals_do_not_mask_guard(self) -> None:
        for literal in (r'''/['"]/''', r'/[/*]/', r'/foo\\/bar/'):
            with self.subTest(literal=literal):
                self.check_file('x.js', 'const pattern = ' + literal + ';\nStreamableHTTPServerTransport(\ncreateMcpExpressApp(', 0)

    def test_transport_guard_in_regex_does_not_count(self) -> None:
        self.check_file('x.js', r'const pattern = /createMcpExpressApp\(/;' + '\nStreamableHTTPServerTransport(', 1)

    def test_transport_regex_after_expression_keywords_does_not_supply_guard(self) -> None:
        for word in ('typeof', 'of', 'in', 'instanceof', 'delete', 'void', 'yield', 'await'):
            with self.subTest(word=word):
                self.check_file('x.js', word + ' /createMcpExpressApp()/;\nStreamableHTTPServerTransport(', 1)
        self.check_file('x.js', 'x / /createMcpExpressApp()/.test(y);\nStreamableHTTPServerTransport(', 1)

    def test_transport_regex_after_control_condition_preserves_guard(self) -> None:
        self.check_file('x.js', 'if (ready) /"/.test(value);\nStreamableHTTPServerTransport(\ncreateMcpExpressApp(', 0)

    def test_transport_division_after_postfix_keeps_same_line_guard(self) -> None:
        for operator in ('++', '--'):
            with self.subTest(operator=operator):
                self.check_file('x.js', 'const rate = count' + operator + ' / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)

    def test_transport_division_after_keyword_property_keeps_guard(self) -> None:
        self.check_file('x.js', 'const rate = stats.in / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)
        self.check_file('x.js', 'obj.if(x) / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)

    def test_transport_division_after_nonnull_assertion_keeps_guard(self) -> None:
        self.check_file('x.ts', 'const rate = count! / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)
        self.check_file('x.ts', 'return !/createMcpExpressApp()/.test(x);\nStreamableHTTPServerTransport(', 1)
        self.check_file('x.ts', 'if (ready) !/"/.test(x); createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)
        self.check_file('x.ts', 'if (ready) !/createMcpExpressApp()/.test(x);\nStreamableHTTPServerTransport(', 1)

    def test_transport_division_after_object_literal_keeps_guard(self) -> None:
        self.check_file('x.js', 'const n = {valueOf: () => 10} / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)

    def test_transport_regex_after_export_default_does_not_mask_guard(self) -> None:
        self.check_file('x.js', 'export default /"/;\ncreateMcpExpressApp();\nStreamableHTTPServerTransport(', 0)

    def test_transport_division_after_function_expression_keeps_guard(self) -> None:
        self.check_file('x.js', 'const n = function() {} / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)
        self.check_file('x.js', 'const n = function(x = f()) {} / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)

    def test_transport_division_after_class_expression_keeps_guard(self) -> None:
        self.check_file('x.js', 'const n = class {} / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)
        self.check_file('x.js', 'const n = class Demo extends Base {} / 2; createMcpExpressApp();\nStreamableHTTPServerTransport(', 0)

    def test_transport_guard_in_template_expression_counts(self) -> None:
        self.check_file('x.js', '`${{ value: createMcpExpressApp() }}`;\nStreamableHTTPServerTransport(', 0)

    def test_transport_guard_in_template_text_does_not_count(self) -> None:
        self.check_file('x.js', '`createMcpExpressApp(`;\nStreamableHTTPServerTransport(', 1)

    def test_transport_guard_in_nested_template_expression_counts(self) -> None:
        self.check_file('x.js', '`${`nested ${createMcpExpressApp()}`}`;\nStreamableHTTPServerTransport(', 0)

    def test_transport_python_enable_false(self) -> None:
        self.check_file('x.py', 'enable_dns_rebinding_protection=False', 1)

    def test_parenthesized_false_and_annotation_disable_transport(self) -> None:
        # Transparent parentheses and a type annotation still assign False.
        for source in ('enable_dns_rebinding_protection = (False)',
                       'enable_dns_rebinding_protection=(False)',
                       'enable_dns_rebinding_protection = ((False))',
                       'enable_dns_rebinding_protection: bool = False',
                       'enable_dns_rebinding_protection: bool = (False)',
                       'TransportSecuritySettings(enable_dns_rebinding_protection=(False))',
                       'enable_dns_rebinding_protection: bool = (\n    False\n)\n'):
            with self.subTest(source=source):
                self.check_file('x.py', source, 1)
        for source in ('enable_dns_rebinding_protection = (False,)',
                       'enable_dns_rebinding_protection = (True)',
                       'enable_dns_rebinding_protection: bool = True',
                       'enable_dns_rebinding_protection = Falsehood',
                       'enable_dns_rebinding_protection = not False',
                       'TransportSecuritySettings(enable_dns_rebinding_protection=(True))',
                       'enable_dns_rebinding_protection: Annotated[bool, field(default=False)] = True',
                       'enable_dns_rebinding_protection: Annotated[bool, field(default="=")] = True'):
            with self.subTest(source=source):
                self.check_file('x.py', source, 0)
        # The equals sign inside the annotation is not the assignment.
        # The value after the annotation is False, so the guard is off.
        self.check_file(
            'x.py',
            'enable_dns_rebinding_protection: Annotated[bool, field(default=True)] = False',
            1)
        self.check_file(
            'x.py',
            'enable_dns_rebinding_protection: Annotated[bool, field(default=True)] = (False)',
            1)

    def test_parenthesized_bind_literal_and_expanded_cors_dict(self) -> None:
        # A wildcard inside transparent parentheses is still that address.
        for line in ('host = ("0.0.0.0")',
                     'host=("0.0.0.0")',
                     'HOST = ("::")',
                     'uvicorn.run(app, host=("0.0.0.0"))',
                     'const host = ("0.0.0.0");',
                     'const opts = { host: ("0.0.0.0") };',
                     'start({ "host": ("::") });',
                     'const host = (("0.0.0.0"));'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', True)
                self.check_js_line(line, 'bind-all-default', True)
        for line in ('const host = ("0.0.0.0") as const;',
                     'const host = ("0.0.0.0" as const);'):
            with self.subTest(line=line):
                self.check_js_line(line, 'bind-all-default', True)
        for line in ('host = ("0.0.0.0") + suffix',
                     'host = ("0.0.0.0",)',
                     'const host = ("0.0.0.0").replaceAll("0", "1");',
                     'const host = ("0.0.0.0") + suffix;',
                     'host = ("0.0.0.0" + suffix)'):
            with self.subTest(line=line):
                self.check_line(line, 'bind-all-default', False)
                self.check_js_line(line, 'bind-all-default', False)
        # **{"allow_origins": ["*"]} is the same keyword as allow_origins=["*"].
        for source in ('CORSMiddleware(app, **{"allow_origins": ["*"]})\n',
                       'CORSMiddleware(app, **{"allow_origins": ["https://safe", "*"]})\n',
                       'CORSMiddleware(\n    app,\n    **{"allow_origins": ["*"]},\n)\n'):
            with self.subTest(source=source):
                self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        for source in ('CORSMiddleware(app, **{"allow_origins": ["https://safe.example"]})\n',
                       'CORSMiddleware(app, **{"other": ["*"]})\n',
                       'opts = {"allow_origins": ["*"]}\n',
                       'CORSMiddleware(app, **{"allow_origins": ["*"], "allow_origins": ["https://safe"]})\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', source)))
        # The last literal allow_origins value replaces the earlier one.
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file(
            'x.py', 'CORSMiddleware(app, **{"allow_origins": ["https://safe"], "allow_origins": ["*"]})\n')))

    def test_python_transport_comments_and_strings_are_not_code(self) -> None:
        for source in ('# enable_dns_rebinding_protection=False',
                       'note = "enable_dns_rebinding_protection=False"',
                       "note = 'enable_dns_rebinding_protection=False'",
                       "note = \"\"\"line\nenable_dns_rebinding_protection=False\nend\"\"\"",
                       'note = "unicode\u2028enable_dns_rebinding_protection=False"'):
            with self.subTest(source=source):
                self.check_file('x.py', source, 0)
        self.check_file('x.py', 'x = fn(enable_dns_rebinding_protection=False) # active', 1)
        self.check_file('x.py', 'x = f"{fn(enable_dns_rebinding_protection=False)}"', 1)
        self.check_file('x.py', 'x = (\n  enable_dns_rebinding_protection=False', 1)
        for ending in ('\r', '\n', '\r\n'):
            with self.subTest(ending=repr(ending)):
                self.check_file('x.py', '# comment' + ending + 'enable_dns_rebinding_protection=False' + ending, 1)
                self.check_file('x.py', '# enable_dns_rebinding_protection=False' + ending + 'value = 1', 0)
                continued = 'x = 1 + \\' + ending + '  2' + ending
                self.check_file('x.py', continued + '# enable_dns_rebinding_protection=False' + ending, 0)
                self.check_file('x.py', continued + 'enable_dns_rebinding_protection=False' + ending, 1)

    def test_python_new_fstring_tokens_do_not_unmask_other_comments(self) -> None:
        import tokenize
        from local_mcp_http_scan.classify import python_code_only
        source = 'f"x"\n# enable_dns_rebinding_protection=False\n'
        tokens = [tokenize.TokenInfo(1000, 'f"', (1, 0), (1, 2), source),
                  tokenize.TokenInfo(1001, 'x"', (1, 2), (1, 4), source),
                  tokenize.TokenInfo(tokenize.COMMENT, '# enable_dns_rebinding_protection=False', (2, 0), (2, 39), source)]
        with patch.object(tokenize, 'FSTRING_START', 1000, create=True), \
             patch.object(tokenize, 'FSTRING_END', 1001, create=True), \
             patch.object(tokenize, 'generate_tokens', return_value=iter(tokens)):
            masked = python_code_only(source)
        # f"x" has no replacement field, so it is a constant literal: masked.
        self.assertTrue(masked.startswith('    \n'))
        self.assertNotIn('enable_dns_rebinding_protection=False', masked)

    def test_transport_python_constructor_string_not_reported(self) -> None:
        self.check_file('x.py', 'StreamableHTTPServerTransport(', 0)

    def test_transport_each_constructor_line_reported(self) -> None:
        self.check_file('x.ts', 'StreamableHTTPServerTransport(\nSSEServerTransport(', 2)

    def test_leading_bom_removed(self) -> None:
        self.assertEqual(self.load_fake([Entry('x.py')], b'\xef\xbb\xbfhello').files, [('x.py', 'hello')])

    def test_not_utf8_finding_only(self) -> None:
        result = self.load_fake([Entry('x.py')], b'\xff')
        self.assertEqual((result.files, [f.rule for f in result.notes]), ([], ['not-utf8']))

    def test_too_large_finding(self) -> None:
        result = self.load_fake([Entry('x.py')], b'x' * 1048577)
        self.assertEqual((result.files, result.notes[0].rule), ([], 'too-large'))

    def test_symlink_file_not_read(self) -> None:
        self.assertEqual(self.load_fake([Entry('x.py')], symlinks=('x.py',)).files, [])

    def test_symlink_dir_not_entered(self) -> None:
        with patch('local_mcp_http_scan.load.os.scandir', return_value=Entries([Entry('link', True)])) as listing:
            load_folder('root', is_symlink=lambda path: path.endswith('/link'))
            self.assertEqual(listing.call_count, 1)

    def check_skipped(self, name: str) -> None:
        with patch('local_mcp_http_scan.load.os.scandir', return_value=Entries([Entry(name, True)])) as listing:
            load_folder('root', is_symlink=lambda path: False)
            self.assertEqual(listing.call_count, 1)

    def test_skip_node_modules(self) -> None:
        self.check_skipped('node_modules')

    def test_skip_dot_git(self) -> None:
        self.check_skipped('.git')

    def test_skip_pycache(self) -> None:
        self.check_skipped('__pycache__')

    def test_scans_target_build_outputs_but_not_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            for directory in ('dist', 'build', 'node_modules'):
                folder = pathlib.Path(root, directory)
                folder.mkdir()
                (folder / 'server.js').write_text('new SSEServerTransport()', encoding='utf-8')
            snapshot = load_folder(root)
            self.assertEqual({path for path, _ in snapshot.files}, {'dist/server.js', 'build/server.js'})
            self.assertEqual(len(scan(snapshot)), 2)

    def test_suffix_tsx_pyi_dts_not_scanned(self) -> None:
        self.assertEqual(self.load_fake([
            Entry('x.tsx'), Entry('x.pyi'), Entry('x.d.ts'),
            Entry('sdk.d.mts'), Entry('sdk.d.cts'), Entry('SDK.D.MTS'),
        ]).files, [])

    def test_declaration_mts_cts_are_not_runtime_source(self) -> None:
        text = 'export declare function SSEServerTransport(path: string): Transport;\n'
        self.assertEqual(classify_file('sdk.d.mts', text), [])
        self.assertEqual(classify_file('sdk.d.cts', text), [])
        self.assertEqual(classify_file('SDK.D.MTS', text), [])
        risk = 'declare const host: "0.0.0.0";\n// const host = "0.0.0.0"\n'
        for path in ('sdk.d.mts', 'sdk.d.cts', 'sdk.d.ts', 'SDK.D.CTS'):
            self.assertEqual(classify_file(path, risk), [], path)
        loaded = self.load_fake([
            Entry('sdk.d.mts'), Entry('sdk.d.cts'), Entry('server.mts'),
        ], b'new SSEServerTransport()')
        self.assertEqual([path for path, _ in loaded.files], ['server.mts'])
        self.check_file('server.mts', 'new SSEServerTransport()', 1)
        self.assertTrue(any(f.rule == 'bind-all-default' for f in classify_file('server.mts', 'const host = "0.0.0.0";\n')))

    def test_hidden_source_directories_are_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            for directory in ('.server', '.config/nested', '.git', '.pytest_cache'):
                folder = pathlib.Path(root, directory)
                folder.mkdir(parents=True)
                (folder / 'server.js').write_text('new SSEServerTransport()', encoding='utf-8')
            snapshot = load_folder(root)
            self.assertEqual({path for path, _ in snapshot.files}, {'.server/server.js', '.config/nested/server.js'})
            self.assertEqual(len(scan(snapshot)), 2)

    def test_deep_directory_tree_does_not_recurse(self) -> None:
        import sys
        depth = sys.getrecursionlimit() + 50
        def listing(path: str) -> Entries:
            return Entries([Entry('a', True)]) if path.count('/') < depth else Entries([Entry('server.js')])
        with patch('local_mcp_http_scan.load.os.scandir', side_effect=listing):
            snapshot = load_folder('root', is_symlink=lambda path: False,
                                   read_bytes=lambda path: b'new SSEServerTransport()')
        self.assertEqual(len(snapshot.files), 1)
        self.assertTrue(snapshot.files[0][0].endswith('/server.js'))
        self.assertEqual(len(scan(snapshot)), 1)

    def test_hidden_source_file_scanned(self) -> None:
        self.assertEqual(self.load_fake([Entry('.hidden.PY')]).files, [('.hidden.PY', '')])

    def test_load_read_oserror(self) -> None:
        with patch('local_mcp_http_scan.load.os.scandir', return_value=Entries([Entry('x.py')])):
            with self.assertRaises(OSError):
                load_folder('root', is_symlink=lambda path: False, read_bytes=self.fail_read)

    def fail_read(self, path: str) -> bytes:
        raise OSError('read failed')

    def test_render_no_findings(self) -> None:
        self.assertEqual(render([], 9), ('no findings (9 files scanned)\n', 0))

    def test_render_findings_and_summary(self) -> None:
        self.assertEqual(render([Finding('a.py', 2, 'wildcard-cors', 'detail')], 1), ('a.py:2: wildcard-cors: detail\nfindings: 1 (1 files scanned)\n', 1))

    def test_render_detail_includes_advisory_url(self) -> None:
        output, code = render(classify_line('a.py', 1, 'req.hostname == "localhost"'), 1)
        self.assertIn('https://github.com/advisories/GHSA-2gpf-2492-q9jh', output)

    def test_sort_order(self) -> None:
        notes = [Finding('b', 0, 'too-large', ''), Finding('a', 1, 'wildcard-cors', ''), Finding('a', 1, 'host-header-as-peer', ''), Finding('a', 0, 'not-utf8', '')]
        self.assertEqual([f.rule for f in scan(Snapshot([], notes))], ['not-utf8', 'host-header-as-peer', 'wildcard-cors', 'too-large'])

    def test_path_with_control_char_escaped(self) -> None:
        self.assertTrue(render([Finding('a\nb.py', 1, 'wildcard-cors', 'detail')], 1)[0].startswith('a\\nb.py:1:'))

    def test_cli_pass_exit_0(self) -> None:
        self.assertEqual(self.cli(['samples/pass']), (0, 'no findings (9 files scanned)\n', ''))

    def test_cli_fail_host_exit_1(self) -> None:
        code, out, err = self.cli(['samples/fail-host'])
        self.assertEqual((code, err, out.count('host-header-as-peer')), (1, '', 2))
        self.assertTrue(out.endswith('findings: 2 (2 files scanned)\n'))

    def test_cli_fail_cors_exit_1(self) -> None:
        code, out, err = self.cli(['samples/fail-cors'])
        self.assertEqual((code, err, out.count('wildcard-cors')), (1, '', 2))

    def test_cli_scanned_count_excludes_skipped_files(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            directory = pathlib.Path(root)
            (directory / 'clean.py').write_text('pass\n', encoding='utf-8')
            (directory / 'invalid.py').write_bytes(b'\xff')
            (directory / 'large.py').write_bytes(b'x' * 1048577)
            code, out, err = self.cli([root])
            self.assertEqual((code, err), (1, ''))
            self.assertIn('not-utf8', out)
            self.assertIn('too-large', out)
            self.assertTrue(out.endswith('findings: 2 (1 files scanned)\n'))

    def test_cli_fail_bind_transport_exit_1(self) -> None:
        code, out, err = self.cli(['samples/fail-bind-transport'])
        self.assertEqual((code, err, out.count('bind-all-default'), out.count('transport-without-guard')), (1, '', 1, 2))

    def test_codex_spacing_and_slash_prefix(self) -> None:
        cases = [
            ('a.js', 'app.use(cors ({}));\n', ['wildcard-cors']),
            ('a.js', 'app.use(cors\t());\n', ['wildcard-cors']),
            ('a.js', 'app.use(cors /* defaults */ ({origin: "*"}));\n', ['wildcard-cors']),
            ('a.js', 'if (req . headers . host === "localhost") {}\n', ['host-header-as-peer']),
            ('a.ts', 'if (req.headers\t.\thost === "127.0.0.1") {}\n', ['host-header-as-peer']),
            ('a.py', 'if request . headers.get("host") == "localhost":\n    pass\n', ['host-header-as-peer']),
            ('a.js', 'const note = \'host="0.0.0.0"\'; const ratio = a / b;\n', []),
            ('a.js', 'const ratio = a / b; const host = "0.0.0.0";\n', ['bind-all-default']),
            ('a.js', 'const ok = a; const note = \'cors()\'; app.use(cors()); x = a / b;\n', ['wildcard-cors']),
            ('a.js', 'if (reqXheaders . host === "localhost") {}\n', []),
        ]
        for path, text, rules in cases:
            with self.subTest(text=text):
                self.assertEqual([f.rule for f in classify_file(path, text)], rules)

    def test_codex_optional_chained_host_reads(self) -> None:
        for path, text in (('a.js', 'if (req?.headers.host === "localhost") {}\n'),
                           ('a.js', 'if (req.headers?.host === "localhost") {}\n'),
                           ('a.ts', 'if (req?.headers?.host === "127.0.0.1") {}\n'),
                           ('a.js', 'if (req?.get("host") === "localhost") {}\n'),
                           ('a.js', 'if (req.get?.("host") === "localhost") {}\n'),
                           ('a.js', 'if (req.headers?.["host"] === "localhost") {}\n'),
                           ('a.ts', 'if (request ?. headers ?. host === "::1") {}\n')):
            with self.subTest(text=text):
                self.assertEqual([f.rule for f in classify_file(path, text)], ['host-header-as-peer'])
        for path, text in (('a.js', 'if (req?.headers.hostname === "localhost") {}\n'),
                           ('a.js', 'const x = ok ?.5 : "localhost";\n'),
                           # Optional chaining is JavaScript syntax only.
                           ('a.py', 'if req?.headers.host == "localhost":\n    pass\n')):
            with self.subTest(text=text):
                self.assertNotIn('host-header-as-peer', [f.rule for f in classify_file(path, text)])

    def test_codex_wildcard_origin_scoped_to_cors_call(self) -> None:
        for line in ('app.use(cors({origin: allowList})); const metadata = {origin: "*"};',
                     'const metadata = {origin: "*"}; app.use(cors({origin: allowList}));',
                     "app.use(cors({origin: allowList, meta: {origin: '*'}}))",
                     'app.use(cors({origin: allowList, list: [{origin: "*"}]}))',
                     'cors({origin: "https://example/*"})'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
                self.check_line(line, 'wildcard-cors', False)
        for line in ('app.use(cors({credentials: false, origin: "*"}))', "cors({'origin': '*'})",
                     'cors({"origin": "*"})', 'const m = {origin: allowList}; app.use(cors({origin: "*"}))',
                     'app.use(cors({meta: {origin: allowList}, origin: "*"}))'):
            with self.subTest(line=line):
                self.check_cors_wildcard_line(line)

    def test_codex_parenthesized_origin_values_unwrapped(self) -> None:
        # Transparent parentheses around the value keep it a wildcard.
        for line in ('cors({origin: ("*")})', "cors({origin: ( ( '*' ) )})", 'cors({origin: (true)})',
                     'app.use(cors({credentials: true, origin: ( true ) }))', 'cors({"origin": ("*")})'):
            with self.subTest(line=line):
                self.check_cors_wildcard_line(line)
        # A comma expression or member access is not the literal itself.
        for line in ('cors({origin: ("*", allowList)})',
                     'cors({origin: (trueish)})', 'cors({origin: ((true), allowList)})',
                     'cors({origin: ("https://example.invalid")})'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
                self.check_line(line, 'wildcard-cors', False)

    def test_codex_origin_value_must_end_the_property(self) -> None:
        # Codex r4796243348 / r4796249338: a suffix expression after the
        # literal (wrapped or not) gives a different value.
        for line in ('cors({origin: ("*").replace("*", "safe")})', 'cors({origin: (true) ? allowList : false})',
                     'cors({origin: ("*").slice(1)})', 'cors({origin: (true) && allowList})',
                     'cors({origin: true ? allowList : false})', 'cors({origin: "*".slice(1)})',
                     'cors({origin: ((true)) || allowList})', 'cors({origin: "*" + suffix})'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
                self.check_line(line, 'wildcard-cors', False)
        # A comma, the closing brace or the end of the text still ends it.
        for line in ('cors({origin: ("*") , credentials: false})', 'cors({origin: (true) })',
                     'cors({origin: true})', 'app.use(cors({credentials: true, origin: ("*"),'):
            with self.subTest(line=line):
                self.check_cors_wildcard_line(line)
        source = 'app.use(cors({\n  origin: (true) && allowList,\n}));\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        source = 'app.use(cors({\n  origin: ("*"),\n}));\n'
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        # A line break does not end the value when an operator follows it.
        source = 'app.use(cors({\n  origin: true\n    && allowList,\n}));\n'
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        source = 'app.use(cors({\n  origin: true\n}));\n'
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))

    def test_codex_multiline_nullish_cors_options_are_defaults(self) -> None:
        # Codex r4796243358 / r4796249324: a formatter may put the nullish
        # argument on its own line.
        for arg in ('null', 'undefined', 'void 0', '/* none */ null', '(null)', '(({}))', '(undefined)', '(void 0)'):
            source = 'app.use(cors(\n  ' + arg + '\n));\n'
            with self.subTest(arg=arg):
                found = [f for f in classify_file('x.js', source) if f.rule == 'wildcard-cors']
                self.assertEqual([f.line for f in found], [1])
        for arg in ('nullable', 'void 0, x', 'null || opts', '"null"'):
            source = 'app.use(cors(\n  ' + arg + '\n));\n'
            with self.subTest(arg=arg):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.js', source)))
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', 'cors(\n  None\n)\n')))

    def test_codex_cors_options_without_origin_are_wildcard(self) -> None:
        # Codex r4796519592: the cors middleware keeps its default origin "*"
        # when the options object has no top-level origin property.
        for line in ('app.use(cors({ credentials: true }))', 'app.use(cors({ methods: ["GET"] }))',
                     'app.use(cors(({ credentials: true })))', 'app.use(cors({ originList: x }))',
                     'app.use(cors({ methods: "origin," }))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        for line in ('app.use(cors({ origin }))', 'app.use(cors({ ...opts }))', 'app.use(cors({ [k]: v }))',
                     'app.use(cors({ "origin": allow }))', 'app.use(cors({ origin: allow, credentials: true }))',
                     'app.use(cors({ credentials: true, origin(o, cb) { cb(null, o === x) } }))',
                     'app.use(cors({ get origin() { return x } }))', 'app.use(cors(({ credentials: true }).x))',
                     'app.use(cors({ credentials: true } && o))', 'app.use(cors({ credentials: true,'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
        for source, lines in (('app.use(cors({\n  credentials: true\n}));\n', [1]),
                              ('app.use(cors({\n  // origin: x\n  credentials: true\n}));\n', [1]),
                              ('app.use(cors({\n  credentials: true, // note\n  origin: allow\n}));\n', []),
                              ('app.use(cors({\n  credentials: true,\n  ...rest\n}));\n', [])):
            with self.subTest(source=source):
                found = [f.line for f in classify_file('x.js', source) if f.rule == 'wildcard-cors']
                self.assertEqual(found, lines)
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', 'cors({"credentials": True})\n')))

    def test_codex_wrapped_cors_origin_through_ts_assertions(self) -> None:
        # Codex r4793254608: TypeScript assertions inside or after the
        # transparent parentheses are erased at runtime, so the wildcard
        # origin still reaches cors(). Codex r4807037260: a conditional
        # type in that assertion is erased too.
        for line in ('app.use(cors(({ origin: "*" } as const)))',
                     'app.use(cors(({ origin: "*" } satisfies CorsOptions)))',
                     'app.use(cors(({ origin: "*" }!)))',
                     'app.use(cors(({ origin: "*" }) as CorsOptions))',
                     'app.use(cors((({ origin: "*" } as const)) as CorsOptions))',
                     'app.use(cors(({ origin: true } as const)))',
                     'app.use(cors(({ origin: "*" } as unknown as CorsOptions), extra))',
                     'app.use(cors(({ origin: "*" } as T extends U ? A : B)))',
                     'app.use(cors(({ origin: "*" } as T extends U ? A extends B ? C : D : E)))',
                     'app.use(cors(({ origin: "*" } as T extends infer U ? U : never)))',
                     'app.use(cors(({ origin: "*" } as Foo<T extends U ? A : B>)))',
                     'app.use(cors(({ origin: true } as string extends string ? CorsOptions : never)))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        for line in ('app.use(cors(({ origin: "*" } as X).y))',
                     'app.use(cors(({ origin: "*" } as X && o)))',
                     'app.use(cors(({ origin: "*" } as)))',
                     'app.use(cors(({ origin: "*" } != o)))',
                     'app.use(cors(({ origin: "*" }) as X || o))',
                     'app.use(cors(({ origin: "*" } as X ? a : b)))',
                     'app.use(cors(({ origin: "*" } as T extends U ? A : B).y))',
                     'app.use(cors(({ origin: "*" } as T extends U ? A : B && o)))',
                     'app.use(cors(({ origin: "*" } as T extends U ? A : B || o)))',
                     'app.use(cors(({ origin: "*" } as T extends U ? A)))',
                     'app.use(cors(({ origin: "*" } as Foo<T extends U ? A : B>).y))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)

    def test_codex_extends_property_and_constrained_infer(self) -> None:
        # Codex r4807240316: `ns.extends` is a property, not a conditional.
        # `infer U extends string` is a constraint, not a second conditional.
        for line in ('app.use(cors(({ origin: "*" } as typeof ns.extends)))',
                     'app.use(cors(({ origin: "*" } as T extends infer U extends string ? A : B)))',
                     'app.use(cors(({ origin: true } as T extends infer U extends string ? A : B)))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        for line in ('app.use(cors(({ origin: "*" } as typeof ns.extends ? safe : safe)))',
                     'app.use(cors((safe as typeof ns.extends ? safe : safe)))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
        self.check_js_line('const host = "0.0.0.0" as typeof ns.extends;', 'bind-all-default', True)
        self.check_js_line(
            'const host = "0.0.0.0" as T extends infer U extends string ? string : never;',
            'bind-all-default', True)
        self.check_js_line(
            'const host = "0.0.0.0" as typeof ns.extends ? "127.0.0.1" : "127.0.0.1";',
            'bind-all-default', False)
        # Codex r4807496584: `1.` is a numeric literal, not `ns.extends`.
        self.check_js_line(
            'app.use(cors(({ origin: "*" } as 1. extends number ? object : never)))',
            'wildcard-cors', True)
        self.check_js_line(
            'const host = "0.0.0.0" as 1. extends number ? string : never;',
            'bind-all-default', True)
        self.check_js_line(
            'app.use(cors(({ origin: "*" } as 1.0.extends ? safe : safe)))',
            'wildcard-cors', False)

    def test_codex_cors_options_without_origin_through_ts_assertions(self) -> None:
        # Codex r4796621147: TypeScript assertions are erased at runtime, so an
        # origin-less options object still keeps the default origin "*".
        for line in ('app.use(cors({ credentials: true } as CorsOptions))',
                     'app.use(cors({ credentials: true } satisfies CorsOptions))',
                     'app.use(cors({ credentials: true }!))',
                     'app.use(cors({ credentials: true } as unknown as CorsOptions))',
                     'app.use(cors({ credentials: true } as Partial<cors.CorsOptions<Request>>))',
                     'app.use(cors({ credentials: true } as const))',
                     'app.use(cors(({ credentials: true }) as CorsOptions))',
                     'app.use(cors(({ credentials: true } as CorsOptions)))',
                     'app.use(cors({ credentials: true } as { credentials: boolean }))',
                     'app.use(cors({ credentials: true } as (o: string) => void))',
                     'app.use(cors({ credentials: true } as T extends U ? A : B))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        for line in ('app.use(cors({ origin: allow } as CorsOptions))',
                     'app.use(cors({ origin: allow } satisfies CorsOptions))',
                     'app.use(cors({ credentials: true } as X && o))',
                     'app.use(cors({ credentials: true } as X || o))',
                     'app.use(cors({ credentials: true } != o))',
                     'app.use(cors(({ credentials: true } as X).y))',
                     'app.use(cors({ credentials: true } as))',
                     'app.use(cors({ credentials: true } as X > y))',
                     'app.use(cors({ credentials: true } as X ? a : b))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
        found = [f.line for f in classify_file('x.ts', 'app.use(cors({\n  credentials: true,\n} as CorsOptions));\n')
                 if f.rule == 'wildcard-cors']
        self.assertEqual(found, [1])

    def test_codex_cors_escaped_origin_key_is_named(self) -> None:
        # Codex r4796621153: an escaped key spells the ordinary origin property.
        for line in ('app.use(cors({ or\\u0069gin: allowList }))', 'app.use(cors({ \\u{6f}rigin: allowList }))',
                     'app.use(cors({ "or\\u0069gin": allowList }))', "app.use(cors({ '\\x6frigin': allowList }))",
                     'app.use(cors({ ["\\x6frigin"]: allowList }))', 'app.use(cors({ get or\\u0069gin() { return x } }))',
                     'app.use(cors({ or\\q: x }))', 'app.use(cors({ "or\\x6": x }))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
        for line in ('app.use(cors({ or\\u0069ginList: allowList }))', 'app.use(cors({ "cred\\u0065ntials": true }))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)

    def test_codex_cors_escaped_bare_origin_key_value_is_checked(self) -> None:
        # Codex r4796894986: an escaped bare key is origin for the value checks too.
        for line in ('app.use(cors({ or\\u0069gin: "*" }))', 'app.use(cors({ or\\u0069gin: true }))',
                     'app.use(cors({ \\u{6f}rigin: ("*") }))', 'app.use(cors({ a: 1, \\u006frigin: true }))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        for line in ('app.use(cors({ or\\u0069gin: allowList }))', 'app.use(cors({ or\\u0069ginx: allowList, origin: allowList }))',
                     'app.use(cors({ or\\u0069gin: true ? allowList : false }))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)

    def test_codex_cors_regex_literal_braces_are_not_delimiters(self) -> None:
        # Codex r4796894992: a regex such as /}/ does not close the options object.
        for source in ('app.use(cors({ pattern: /}/, origin: "*" }))\n', 'app.use(cors({ pattern: /}/ }))\n',
                       'app.use(cors({ pattern: /[)}]/i, origin: true }))\n',
                       'app.use(cors({\n  pattern: /}/,\n  origin: "*"\n}))\n'):
            with self.subTest(source=source):
                self.assertEqual([f.line for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors'], [1])
        for source in ('app.use(cors({ pattern: /}/, origin: allowList }))\n',
                       'app.use(cors({\n  pattern: /}/,\n  origin: allowList\n}))\n',
                       'app.use(cors({ ratio: a / b, origin: allowList }))\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))

    def test_codex_postfix_update_then_division_is_not_a_regex(self) -> None:
        # Codex r4797026030: after a++ or b-- a slash divides; it does not start a regex.
        for source in ('app.use(cors({ ratio: a++ / b, origin: allowList, x: d / c }))\n',
                       'app.use(cors({ ratio: a-- / b, origin: allowList, x: d / c }))\n',
                       'app.use(cors({ ratio: x[i]++ / b, origin: allowList, x: d / c }))\n',
                       'app.use(cors({ ratio: f()-- / b, origin: allowList, x: d / c }))\n'):
            with self.subTest(source=source):
                self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', source)))
        for source in ('app.use(cors({ ratio: a++ / b, origin: "*", x: d / c }))\n',
                       'app.use(cors({ ratio: a++ / b, x: d / c }))\n'):
            with self.subTest(source=source):
                self.assertEqual([f.line for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors'], [1])
        # A binary + or - still allows a regex after it; braces inside stay pattern text.
        for source in ('app.use(cors({ pattern: a + /}/.source, origin: "*" }))\n',
                       'app.use(cors({ pattern: a - /}/.lastIndex, origin: "*" }))\n'):
            with self.subTest(source=source):
                self.assertEqual([f.line for f in classify_file('x.ts', source) if f.rule == 'wildcard-cors'], [1])
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file(
            'x.ts', 'app.use(cors({ pattern: a + /}/.source, origin: allowList }))\n')))

    def test_codex_escaped_bare_guard_key_is_a_guard(self) -> None:
        # Codex r4796894998: JavaScript reads the escaped bare key as the guard.
        for key in ('enableDnsRebindingProtect\\u0069on', '\\u{65}nableDnsRebindingProtection'):
            source = 'const t = new SSEServerTransport({' + key + ': true})\n'
            with self.subTest(key=key):
                self.assertFalse(any(f.rule == 'transport-without-guard' for f in classify_file('x.ts', source)))
        for key in ('enableDnsRebindingProtect\\u0069onX', 'enableDnsRebindingProtect\\u0069on: false, x'):
            source = 'const t = new SSEServerTransport({' + key + ': true})\n' if 'false' not in key else \
                'const t = new SSEServerTransport({' + key + ': 1})\n'
            with self.subTest(key=key):
                self.assertTrue(any(f.rule == 'transport-without-guard' for f in classify_file('x.ts', source)))

    def test_codex_nullish_cors_options_are_defaults(self) -> None:
        # The cors middleware merges its defaults (origin "*") for nullish options.
        for line in ('app.use(cors(undefined))', 'cors( null )', 'cors(void 0)',
                     'app.use(cors(({})))', 'cors((null))', 'cors(((undefined)))', 'cors(( void 0 ))',
                     'cors( ( ( ) ) )'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', True)
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', 'app.use(cors /* x */ (null));')))
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in classify_file('x.ts', 'app.use(cors((/* x */ null)));')))
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', 'cors(None)')))
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in classify_file('x.py', 'cors((None))')))
        for line in ('cors(undefinedOptions)', 'cors(nullable)', 'cors(void 0, x)', 'cors(null || opts)',
                     'cors("null")', 'createCors(null)', 'cors((null, opts))', 'cors((undefinedOptions))',
                     'cors(("null"))', 'cors((null || opts))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)

    def test_codex_many_transparent_parens_stay_linear(self) -> None:
        # Codex r4799848046: each wrapper must not scan the whole suffix again.
        wrapped = '(' * 4000 + 'null' + ')' * 4000
        started = time.process_time()
        self.check_js_line('cors(' + wrapped + ')', 'wildcard-cors', True)
        self.assertLess(time.process_time() - started, 0.5)
        comma = '(' * 4000 + 'null, opts' + ')' * 4000
        started = time.process_time()
        self.check_js_line('cors(' + comma + ')', 'wildcard-cors', False)
        self.assertLess(time.process_time() - started, 0.5)

    def test_codex_parenthesized_cors_options_unwrapped(self) -> None:
        # Transparent parentheses pass the same object literal to cors.
        for line in ('app.use(cors(({origin: "*"})))', 'cors( ( ( {origin: "*"} ) ) )',
                     'app.use(cors(({origin: true})))', 'app.use(cors(({credentials: true, origin: "*",'):
            with self.subTest(line=line):
                self.check_cors_wildcard_line(line)
        # A comma expression or member access is not the wrapped literal itself.
        for line in ('app.use(cors(({origin: "*"}, allowList)))', 'app.use(cors(({origin: "*"}).safe))',
                     'app.use(cors(({origin: allowList})))', 'app.use(cors((pick({origin: "*"}))))'):
            with self.subTest(line=line):
                self.check_js_line(line, 'wildcard-cors', False)
                self.check_line(line, 'wildcard-cors', False)

    def test_percent_precision_limits_followed_text(self) -> None:
        # A static %s precision writes only that many characters.
        # "%.0s" % "*" is empty. "%.1s" % "safe*" is "s".
        self.check_line('allow_origins="%.0s" % "*"', 'wildcard-cors', False)
        self.check_line('allow_origins="%.s" % "*"', 'wildcard-cors', False)
        self.check_line('allow_origins="%.1s" % "safe*"', 'wildcard-cors', False)
        self.check_line('allow_origins="%.1s" % "*safe"', 'wildcard-cors', True)
        self.check_line('allow_origins="%s" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%.5s" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%10s" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%(k).0s" % {"k": "*"}', 'wildcard-cors', False)
        self.check_line('allow_origins="%.1r" % "*"', 'wildcard-cors', False)
        self.check_line('allow_origins="%.2r" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%.0s%.1s" % ("*", "x*")', 'wildcard-cors', False)

    def test_format_mapping_is_built_once_per_literal(self) -> None:
        import local_mcp_http_scan.classify as classify
        calls = []  # type: List[int]
        real = classify._collect_mapping

        def wrapped(node, found, depth=0):
            calls.append(id(node))
            return real(node, found, depth)

        line = 'allow_origins="{0[a]}{0[b]}{0[c]}".format({"a": "safe", "b": "ok", "c": "*"})\n'
        with patch.object(classify, '_collect_mapping', wrapped):
            found = classify_line('x.py', 1, line)
        self.assertTrue(any(f.rule == 'wildcard-cors' for f in found))
        self.assertEqual(len(calls), 1)
        quiet = 'allow_origins="{0[a]}{0[b]}".format({"a": "safe", "b": "ok"})\n'
        with patch.object(classify, '_collect_mapping', wrapped):
            calls.clear()
            found = classify_line('x.py', 1, quiet)
        self.assertFalse(any(f.rule == 'wildcard-cors' for f in found))
        self.assertEqual(len(calls), 1)

    def test_formatted_collection_element_is_exact(self) -> None:
        # ["%s" % "*"] is ["*"]. ["%s" % "safe*"] is ["safe*"].
        # ["%s*%s" % ("a", "b")] is ["a*b"], which is not the element "*".
        for line in (
            'allow_origins=["%s" % "*"]',
            'allow_origins=("%s" % "*",)',
            'allow_origins={"%s" % "*"}',
            'allow_origins=["{}".format("*")]',
            'allow_origins=["%.*s" % (1, "*safe")]',
            'allow_origins=["%c" % 42]',
            'allow_origins=["%(x)c" % {"x": 42}]',
            'allow_origins=["{:.1s}".format("*safe")]',
        ):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', True)
        for line in (
            'allow_origins=["%s" % "safe*"]',
            'allow_origins=["%.0s" % "*"]',
            'allow_origins=["%s*%s" % ("a", "b")]',
            'allow_origins=["{:.0s}".format("*")]',
            'allow_origins=["{}".format("safe*")]',
            'allow_origins=["%s" % name]',
        ):
            with self.subTest(line=line):
                self.check_line(line, 'wildcard-cors', False)

    def test_star_precision_char_and_format_spec(self) -> None:
        # "%.*s" % (0, "*") is empty. A unary minus is a precision of -1.
        # "%c" % 42 is "*". "{:.0s}".format("*") is empty.
        self.check_line('allow_origins="%.*s" % (0, "*")', 'wildcard-cors', False)
        self.check_line('allow_origins="%.*s" % (1, "safe*")', 'wildcard-cors', False)
        self.check_line('allow_origins="%.*s" % (1, "*safe")', 'wildcard-cors', True)
        self.check_line('allow_origins="%.*s" % (-1, "*")', 'wildcard-cors', False)
        self.check_line('allow_origins="%.*s" % (name, "safe*")', 'wildcard-cors', True)
        self.check_line('allow_origins="%.*s-%s" % (0, "*", name)', 'wildcard-cors', False)
        self.check_line('allow_origins="%.*s-%s" % (-1, "*", name)', 'wildcard-cors', False)
        self.check_line('allow_origins="%c" % 42', 'wildcard-cors', True)
        self.check_line('allow_origins="%(x)c" % {"x": 42}', 'wildcard-cors', True)
        self.check_line('allow_origins="%(x)c" % {"x": 42, "y": name}', 'wildcard-cors', True)
        self.check_line('allow_origins="%(x)c" % {"x": 65, "y": name}', 'wildcard-cors', False)
        self.check_line('allow_origins="%c" % 65', 'wildcard-cors', False)
        self.check_line('allow_origins="%c" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%.0c" % 42', 'wildcard-cors', True)
        self.check_line('allow_origins="%c-%s" % (42, name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:.0s}".format("*")', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.0}".format("*")', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.1s}".format("safe*")', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.1s}".format("*safe")', 'wildcard-cors', True)
        self.check_line('allow_origins="{!r:.1}".format("*")', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.0s}{}".format("*", name)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.1s}{}".format("safe*", name)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.1s}{}".format("*safe", name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{!r:.1}{}".format("*", name)', 'wildcard-cors', False)

    def test_static_format_width_is_not_materialized(self) -> None:
        # Codex r4809167823: a static width must not build the padded text.
        # "%2000000000s" % "x" and "{:2000000000}".format("x") stay small.
        # A star in the value is still seen. A padded element is not exactly "*".
        wide = '2000000000'
        started = time.process_time()
        self.check_line('allow_origins="%' + wide + 's" % "x"', 'wildcard-cors', False)
        self.check_line('allow_origins="%' + wide + 's" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins=["%' + wide + 's" % "*"]', 'wildcard-cors', False)
        self.check_line('allow_origins="%*s" % (' + wide + ', "x")', 'wildcard-cors', False)
        self.check_line('allow_origins="%*s" % (' + wide + ', "*")', 'wildcard-cors', True)
        self.check_line('allow_origins=["%*s" % (' + wide + ', "*")]', 'wildcard-cors', False)
        self.check_line('allow_origins="%*s" % (-' + wide + ', "x")', 'wildcard-cors', False)
        self.check_line('allow_origins="%*s" % (-' + wide + ', "*")', 'wildcard-cors', True)
        self.check_line('allow_origins="%*.*s" % (' + wide + ', 0, "*")', 'wildcard-cors', False)
        self.check_line('allow_origins="%*.*s" % (' + wide + ', 1, "*")', 'wildcard-cors', True)
        self.check_line('allow_origins=["%*.*s" % (' + wide + ', 1, "*")]', 'wildcard-cors', False)
        self.check_line('allow_origins="%(k)' + wide + 's" % {"k": "x"}', 'wildcard-cors', False)
        self.check_line('allow_origins="%(k)' + wide + 's" % {"k": "*"}', 'wildcard-cors', True)
        self.check_line('allow_origins=["%(k)' + wide + 's" % {"k": "*"}]', 'wildcard-cors', False)
        self.check_line('allow_origins="{:' + wide + '}".format("x")', 'wildcard-cors', False)
        self.check_line('allow_origins="{:' + wide + '}".format("*")', 'wildcard-cors', True)
        self.check_line('allow_origins=["{:' + wide + '}".format("*")]', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*>' + wide + '}".format("x")', 'wildcard-cors', True)
        self.check_line('allow_origins=["{:*>' + wide + '}".format("x")]', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*>' + wide + '}".format("")', 'wildcard-cors', True)
        self.check_line('allow_origins=["{:*>' + wide + '}".format("")]', 'wildcard-cors', False)
        self.check_line('allow_origins="{:{}}".format("x", ' + wide + ')', 'wildcard-cors', False)
        self.check_line('allow_origins="{:{}}".format("*", ' + wide + ')', 'wildcard-cors', True)
        self.check_line('allow_origins=["{:{}}".format("*", ' + wide + ')]', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*>{}}".format("x", ' + wide + ')', 'wildcard-cors', True)
        self.check_line('allow_origins=["{:*>1}".format("")]', 'wildcard-cors', True)
        filled = 'x' * 2000
        self.check_line('allow_origins="{:*>2000}".format("' + filled + '")', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*>2000}".format("' + ('x' * 1999) + '")', 'wildcard-cors', True)
        self.assertLess(time.process_time() - started, 0.5)

    def test_integer_format_keys_and_nested_spec_and_precision(self) -> None:
        # Codex r4809261533: {0[0]} reads the integer key 0.
        # Codex r4809261536: a static nested spec still applies when another
        # argument is dynamic. Codex r4809261541: a huge numeric precision
        # is not built.
        import local_mcp_http_scan.classify as classify
        self.check_line('allow_origins="{0[0]}".format({0: "*"})', 'wildcard-cors', True)
        self.check_line('allow_origins="{[0]}".format({0: "*"})', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[00]}".format({0: "*"})', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[1]}".format({True: "*"})', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[0]}{1}".format({0: "*"}, name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[0]}".format({0: "safe"})', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[0]}".format({"0": "*"})', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[-1]}".format({-1: "*"})', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[-1]}".format({"-1": "*"})', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[0]}".format(["*"])', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:{1}}{2}".format("x", "*<2", name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:{1}}{2}".format("x", "<2", name)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:{}}{}".format("x", "*<2", name)', 'wildcard-cors', True)
        wide = '2000000000'
        started = time.process_time()
        self.check_line('allow_origins="%.' + wide + 'f" % 1.0', 'wildcard-cors', False)
        self.check_line('allow_origins="%.' + wide + 'd" % 1', 'wildcard-cors', False)
        self.check_line('allow_origins="%.*f" % (' + wide + ', 1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.' + wide + 'f}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:.' + wide + 'e}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*>5.' + wide + 'f}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*>' + wide + '.1f}".format(1.0)', 'wildcard-cors', True)
        self.assertLess(time.process_time() - started, 0.5)
        samples = (0.0, -0.0, 1.0, -1.25, 9.996, 10.0, 1234.5, 1e20, float('inf'), float('-inf'), float('nan'))
        for number in samples:
            for precision in (0, 1, 6, 20):
                for spec in ('.' + str(precision) + 'f', '+.' + str(precision) + 'f',
                             '.' + str(precision) + 'e', '.' + str(precision) + '%',
                             ',.' + str(precision) + 'f', '#.' + str(precision) + 'f'):
                    got = classify._presentation_length(number, spec)
                    real = len(format(number, spec))
                    self.assertEqual(got, real, (number, spec, got, real))

    def test_partial_format_non_string_and_dynamic_dict_keys(self) -> None:
        # Static non-string values still format when another argument is dynamic.
        self.check_line('allow_origins="{0:c}{1}".format(42, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:c}{1}".format(+42, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:c}{1}".format(65, suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:{1}}{2}".format(42, "c", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:{1:c}<2}{2}".format("x", 42, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*<2}{1}".format(1, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0!r:.1}{1}".format(["*"], suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="%c%s" % (+42, suffix)', 'wildcard-cors', True)
        wide = '2000000000'
        started = time.process_time()
        self.check_line('allow_origins="{0:*>' + wide + 'd}{1}".format(1, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:.' + wide + 'f}{1}".format(1.0, suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:.' + wide + 'f}{1}".format(True, suffix)', 'wildcard-cors', False)
        self.assertLess(time.process_time() - started, 0.5)
        # Constant keys that come after a dynamic key or unpack deterministically win.
        self.check_line('allow_origins="{0[x]}{1}".format({key: "safe", "x": "*"}, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[x]}{1}".format({**other, "x": "*"}, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[x]:c}{1}".format({key: 65, "x": 42}, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="%(x)s" % {key: "safe", "x": "*"}', 'wildcard-cors', True)
        self.check_line('allow_origins="{x}{1}".format(suffix, **{key: "safe", "x": "*"})', 'wildcard-cors', True)
        # A dynamic key or unpack after a constant key can overwrite it.
        self.check_line('allow_origins="{0[x]}{1}".format({"x": "*", key: "safe"}, suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[x]}{1}".format({"x": "*", **other}, suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="%(x)s" % {"x": "*", key: "safe"}', 'wildcard-cors', False)
        self.check_line('allow_origins="{x}{1}".format(suffix, **{"x": "*", key: "safe"})', 'wildcard-cors', False)
        # Nested static unpacks keep earlier keys; a dynamic key inside clears them.
        self.check_line('allow_origins="{0[a]}{1}".format({"a": "*", **{"b": "safe"}}, suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[a]}{1}".format({"a": "*", **{key: "safe", "b": "ok"}}, suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[b]}{1}".format({"a": "*", **{key: "safe", "b": "*"}}, suffix)', 'wildcard-cors', True)

    def test_static_bytes_format_operands_and_alt_g_precision(self) -> None:
        import local_mcp_http_scan.classify as classify
        # Static bytes operands format to their b'...' representation.
        self.check_line('allow_origins="%s" % b"*"', 'wildcard-cors', True)
        self.check_line('allow_origins="{}".format(b"*")', 'wildcard-cors', True)
        self.check_line('allow_origins="%s" % b"safe"', 'wildcard-cors', False)
        self.check_line('allow_origins="{}".format(b"safe")', 'wildcard-cors', False)
        self.check_line('allow_origins=["%s" % b"*"]', 'wildcard-cors', False)
        self.check_line('allow_origins=["{}".format(b"*")]', 'wildcard-cors', False)
        self.check_line('allow_origins="%.2s" % b"*"', 'wildcard-cors', False)
        self.check_line('allow_origins="%.3s" % b"*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%s %s" % (suffix, b"*")', 'wildcard-cors', True)
        self.check_line('allow_origins="%.2s %s" % (b"*", suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{} {}".format(suffix, b"*")', 'wildcard-cors', True)
        self.check_line('allow_origins="{!s:.2} {}".format(b"*", suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{!r} {}".format(b"*", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="%d" % b"*"', 'wildcard-cors', False)
        self.check_line('allow_origins="{:s}".format(b"*")', 'wildcard-cors', False)
        # Alternate-form g/G and default float retain trailing zeros, so large
        # precision suppresses * padding when width <= rendered length.
        alt = '#'
        self.check_line('allow_origins="{:*<' + alt + '1500.2000g}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + '2001.2000g}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + '2002.2000g}".format(1.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:*<' + alt + '500.2000g}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<500.2000f}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + '1500.2000G}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + '1500.2000}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + '2002.2000}".format(1.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:*<1500.2000g}".format(1.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:*<' + alt + '2005.2000g}".format(1e-5)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + '2006.2000g}".format(1e-5)', 'wildcard-cors', True)
        wide = '2000000000'
        started = time.process_time()
        self.check_line('allow_origins="{:*<' + alt + '1500.' + wide + 'g}".format(1.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{:*<' + alt + wide + '.2000g}".format(1.0)', 'wildcard-cors', True)
        self.assertLess(time.process_time() - started, 0.5)
        samples = (0.0, -0.0, 1.0, -1.25, 9.996, 0.0001, 1e-5, 12345.0, 1e20,
                   9.8159012289123e99, 9.999999999999998e99, float('inf'), float('-inf'), float('nan'))
        for number in samples:
            for precision in (0, 1, 2, 6, 20, 2000):
                for spec in ('#.' + str(precision) + 'g', '+#.' + str(precision) + 'g',
                             '#,.' + str(precision) + 'g', '#.' + str(precision) + 'G',
                             '#.' + str(precision), '.' + str(precision) + 'e',
                             '.' + str(precision) + 'E', '#.' + str(precision) + 'e'):
                    got = classify._presentation_length(number, spec)
                    real = len(format(number, spec))
                    self.assertEqual(got, real, (number, spec, got, real))

    def test_mixed_auto_named_and_float_precision_padding(self) -> None:
        # Automatic positional fields may be mixed with named fields, including
        # inside nested specs; only automatic + explicit numeric numbering conflicts.
        self.check_line('allow_origins="{} {x}".format("*", x=name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{x} {}".format("*", x=name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:{w}} {x}".format("x", w="*<2", x=name)', 'wildcard-cors', True)
        self.check_line('allow_origins="{x.a:{}} {}".format("*<2", "*", x=obj)', 'wildcard-cors', True)
        self.check_line('allow_origins="{} {0}".format("*", "a")', 'wildcard-cors', False)
        self.check_line('allow_origins="{0} {}".format("*", "a")', 'wildcard-cors', False)
        self.check_line('allow_origins="{} {x:{0}}".format("*", "a", x=obj)', 'wildcard-cors', False)
        self.check_line('allow_origins="{x:{0}} {}".format("a", "*", x=obj)', 'wildcard-cors', False)
        # Non-alternate default float with capped precision keeps star padding.
        self.check_line('allow_origins="{:*<5.1025}".format(1.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:*<3.1025}".format(1.0)', 'wildcard-cors', False)
        # Huge e precision measures exponent without .0e boundary rounding.
        self.check_line('allow_origins="{:*<2007.2000e}".format(9.8159012289123e99)', 'wildcard-cors', True)
        self.check_line('allow_origins="{:*<2006.2000e}".format(9.8159012289123e99)', 'wildcard-cors', False)

    def test_partial_format_collection_elements_and_string_subscripts(self) -> None:
        # Unused dynamic arguments do not hide statically known collection elements,
        # while exact-element checks stay strict.
        self.check_line('allow_origins=["{0}".format("*", suffix)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{}".format("*", suffix)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{a}".format(a="*", b=suffix)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{a}".format(**{"a": "*", "b": suffix})]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{a}".format(**{dyn: "safe", "a": "*"})]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{a}".format(**{"a": "*", dyn: "safe"})]', 'wildcard-cors', False)
        self.check_line('allow_origins=["{0[0]}".format(["*", suffix], other)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{0[a]}".format({"a": "*", "b": suffix})]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{0:{1}}".format("", "*<1", suffix)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{0:{1}}".format("x", "*<2", suffix)]', 'wildcard-cors', False)
        self.check_line('allow_origins=["a{0}".format("*", suffix)]', 'wildcard-cors', False)
        self.check_line('allow_origins=["{0}{1}".format("*", suffix)]', 'wildcard-cors', False)
        self.check_line('allow_origins=["%(a)s" % {"a": "*", "b": suffix}]', 'wildcard-cors', True)
        self.check_line('allow_origins=["%(a)s" % {"a": "x*", "b": suffix}]', 'wildcard-cors', False)
        # Static string and bytes subscripts work in partial format calls and
        # in nested format specs.
        self.check_line('allow_origins="{0[0]}{1}".format("*", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[1]}{1}".format("a*", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[0]}{1}".format("a*", suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[-1]}{1}".format("a*", suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[0]}{1}".format(b"*", suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[0]:c}{1}".format(b"*", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[0][0]}{1}".format(["*"], suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0[0][0]:c}{1}".format([b"*"], suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:{1[0]}<2}{2}".format("x", "*", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins=["{0[0]}".format("*", suffix)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{0[0]:c}".format(b"*", suffix)]', 'wildcard-cors', True)
        self.check_line('allow_origins=["{0[0]}".format(b"*", suffix)]', 'wildcard-cors', False)

    def test_huge_decimal_format_digits_and_unary_floats(self) -> None:
        # Widths, precisions, and field indexes past Python's 4300-digit
        # integer-string conversion limit must not raise ValueError.
        huge = '9' * 5000
        zeros = '0' * 5000
        self.check_line('allow_origins="%' + huge + 's" % "safe"', 'wildcard-cors', False)
        self.check_line('allow_origins="%' + huge + 's" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%.' + huge + 'f" % 1.0', 'wildcard-cors', False)
        self.check_line('allow_origins="%.' + huge + 'd" % 1', 'wildcard-cors', False)
        self.check_line('allow_origins="%.' + huge + 's" % "safe"', 'wildcard-cors', False)
        self.check_line('allow_origins="%.' + huge + 's" % "*"', 'wildcard-cors', True)
        self.check_line('allow_origins="%.' + zeros + '5f" % 1.0', 'wildcard-cors', False)
        self.check_line('allow_origins="{' + huge + '}".format("safe")', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[' + huge + ']}".format(["safe"])', 'wildcard-cors', False)
        self.check_line('allow_origins="{0[' + huge + ']}".format({0: "safe"})', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:^' + huge + 's}".format("safe")', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:*^' + huge + 's}".format("safe")', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^' + zeros + '5s}".format("https://a.example")', 'wildcard-cors', False)
        # Unary +/- on static floats folds before inspecting format fill,
        # preserving negative zero.
        self.check_line('allow_origins="{0:*^5.6f}".format(-0.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:*^9.6f}".format(-0.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:*^10.6f}".format(-0.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^9.6f}".format(+0.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^8.6f}".format(+0.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:*^9.6f}".format(--0.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^5.2f}".format(-1.5)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:*^10.2f}".format(-1.5)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^2003.2000f}".format(-0.0)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:*^2004.2000f}".format(-0.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^2003.2000f}".format(+0.0)', 'wildcard-cors', True)
        self.check_line('allow_origins="{0:*^5.6f}".format(-0.0, suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:{1}}{2}".format(-0.0, "*^5.6f", suffix)', 'wildcard-cors', False)
        self.check_line('allow_origins="{0:{1}}{2}".format(-0.0, "*^10.6f", suffix)', 'wildcard-cors', True)
        self.check_line('allow_origins="%.2f" % -0.0', 'wildcard-cors', False)

    def test_cli_no_args(self) -> None:
        self.assertEqual(self.cli([])[0], 2)

    def test_cli_two_targets(self) -> None:
        self.assertEqual(self.cli(['samples/pass', 'samples/pass'])[0], 2)

    def test_cli_dash_target(self) -> None:
        self.assertEqual(self.cli(['-target'])[0], 2)

    def test_cli_missing_target(self) -> None:
        self.assertEqual(self.cli(['samples/missing'])[0], 2)

    def test_cli_target_is_file(self) -> None:
        self.assertEqual(self.cli(['samples/pass/peer.py'])[0], 2)

    def test_cli_empty_stdout_on_error(self) -> None:
        code, out, err = self.cli([])
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err.startswith('error: '))
        self.assertEqual(len(err.splitlines()), 1)

    def test_cli_oserror_exit_2(self) -> None:
        with patch('local_mcp_http_scan.cli.load_folder', side_effect=OSError('failed')):
            code, out, err = self.cli(['samples/pass'])
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err.startswith('error: '))
        self.assertEqual(len(err.splitlines()), 1)
