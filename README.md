# Local MCP HTTP scan

This offline scanner is a pre-install and review aid. A clean scan does not prove a server is safe. It never imports or runs scanned files. Matching is line-based; `transport-without-guard` checks guards at file level, so a guard in another file needs a manual look. Real fixes are stdio, a token, and the SDK's own Host/Origin validation.

JavaScript detection uses a lexical heuristic, not a full JavaScript parser. It masks comments and string text and scans template expressions as code. Slash syntax can be ambiguous: when it precedes a possible constructor or a needed guard, the scanner reports `transport-analysis-uncertain` for manual review. This can include constructors mentioned in later comments, strings, or regex literals. Other JavaScript risk checks mask comments and non-risk strings before the first ambiguous slash. At and after that slash, they scan raw lines and can report examples in comments or strings.

Python transport-setting checks mask comments and ordinary strings. F-strings remain unmasked because their expressions may execute code. If tokenization fails, the file is scanned without masking.

From this directory, run `python3 -B -m local_mcp_http_scan.cli TARGET`. The output includes rule names and advisory links. Exit codes are 0 for no findings, 1 for findings, and 2 for errors. Source files larger than 1 MiB or invalid UTF-8 are reported without scanning.

Rules and related advisories:

- `host-header-as-peer`: [GHSA-2gpf-2492-q9jh](https://github.com/advisories/GHSA-2gpf-2492-q9jh), [GHSA-f8rf-rcrx-h6r9](https://github.com/advisories/GHSA-f8rf-rcrx-h6r9). Host reads include Express `req.get('host')` and `req.header('host')` in JavaScript and TypeScript files only. Spaces or tabs around a member-access dot (`req . headers . host`) still count. In JavaScript and TypeScript, optional chaining (`req?.headers.host`, `req.headers?.["host"]`, `req?.get("host")`) also counts.
- `wildcard-cors`: [GHSA-rvjm-7hvp-f868](https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-rvjm-7hvp-f868). This includes `cors({origin: true})`, which reflects every request Origin. Only an `origin: true` or `origin: "*"` key at the top level of the object passed to that `cors(...)` call counts; the same key in an unrelated object on the line does not. Transparent parentheses around that object (`cors(({origin: "*"}))`) do not hide it. Spaces or a comment between `cors` and `(` do not hide the call.
- `bind-all-default`: [GHSA-9x8x-crjq-g64h](https://github.com/advisories/GHSA-9x8x-crjq-g64h), [GHSA-f8rf-rcrx-h6r9](https://github.com/advisories/GHSA-f8rf-rcrx-h6r9)
  Node treats a digit-only string such as `listen("3000")` as TCP port 3000, not an IPC path, so it is reported like the number `3000`. Path-shaped strings such as `"/tmp/app.sock"` are IPC paths.
- `bind-host-uncertain`: listen arguments may use an unspecified TCP host and require manual review.
- `transport-analysis-uncertain`: JavaScript slash syntax prevents a confident constructor or guard decision.
- `transport-without-guard`: [GHSA-833v-v58w-294h](https://github.com/advisories/GHSA-833v-v58w-294h), [GHSA-pqh8-4pj7-32xx](https://github.com/advisories/GHSA-pqh8-4pj7-32xx), [GHSA-44wm-wffw-6fq9](https://github.com/advisories/GHSA-44wm-wffw-6fq9), [GHSA-mx6p-3fg7-v6pj](https://github.com/advisories/GHSA-mx6p-3fg7-v6pj)
