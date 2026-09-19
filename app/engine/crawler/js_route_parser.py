"""
Pure-text parser for likely application/API routes referenced inside
JavaScript source.

Deliberately NOT a browser or JS engine: no `eval`, no AST execution,
no `Function()`, no headless browser, no template-literal
interpolation is ever actually evaluated. Everything here is regex/
string-level pattern matching over the raw JS text a crawler already
fetched, in the same spirit as `technology_scanner.py`'s signal-based
fingerprinting (a match is a candidate signal, not a guaranteed live
route -- the caller/crawler decides what to do with it).

Intended usage: a crawler fetches a `.js` file (or an inline `<script>`
block) as plain text and calls `extract_route_candidates(text, ...)`.
This module never performs any network I/O itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

# Hard caps so a huge/adversarial/minified bundle can't make this run away
# in time or memory. _MAX_SCAN_CHARS bounds how much of the input is even
# tokenized; _MAX_RAW_MATCHES bounds how many literal-string matches are
# considered before dedup; DEFAULT_MAX_RESULTS bounds what's returned.
_MAX_SCAN_CHARS = 2_000_000
_MAX_RAW_MATCHES = 20_000
DEFAULT_MAX_RESULTS = 200

# Paths starting with any of these are treated as much stronger route
# signals than an arbitrary "/something" string literal -- these are the
# conventional mount points real backends use for their API surface.
_API_PREFIXES = (
    "/api/", "/api", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/",
    "/service/", "/services/", "/internal/", "/gateway/", "/rpc/",
    "/webhook", "/webhooks/", "/admin/api/", "/backend/",
)

# Extensions that mean "this is a static asset reference, not an API
# route" even though it's a relative path string. Checked against the
# path with any query/fragment stripped.
_NOISE_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp",
    ".css", ".scss", ".sass", ".less",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg",
    ".map", ".txt", ".md", ".pdf",
)

# Non-route URL schemes / pseudo-protocols that occasionally show up as
# quoted string literals right next to real API calls and would
# otherwise slip through the "starts with /" check via a leading
# "javascript:/..." style oddity, or get caught by the bare-string scan.
_NOISE_PREFIXES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "about:", "chrome:")

# Well-known non-route strings that are technically "/"-prefixed-looking
# or otherwise pattern-match but are near-universally false positives in
# real-world JS bundles (XML/XHTML namespaces bundled into SVG polyfills,
# source-map comments, etc).
_NOISE_SUBSTRINGS = (
    "w3.org", "xmlns", "sourcemappingurl", "creativecommons.org",
)

_MAX_ROUTE_LEN = 200

# A conservative string-literal tokenizer: single/double/backtick quoted,
# handling backslash escapes and not spanning actual newlines for ' and "
# (backticks are allowed to span lines, since template literals can).
_STRING_RE = re.compile(
    r"""
    '(?P<sq>(?:\\.|[^'\\\n])*)'
    |
    "(?P<dq>(?:\\.|[^"\\\n])*)"
    |
    `(?P<bt>(?:\\.|[^`\\])*)`
    """,
    re.VERBOSE,
)

# ${ ... } inside a template literal -- matched non-greedily and only one
# level deep (conservative: nested braces inside the interpolation are not
# fully balanced-parsed, since that would require real JS parsing; a
# non-greedy match is good enough for the common `${id}` / `${obj.id}` case
# this parser targets).
_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^{}]*\}")

_FETCH_CALL_RE = re.compile(r"\bfetch\s*\(\s*", re.IGNORECASE)

_AXIOS_METHOD_CALL_RE = re.compile(
    r"\baxios\s*\.\s*(get|post|put|delete|patch|head|options|request)\s*\(\s*",
    re.IGNORECASE,
)
_AXIOS_BARE_CALL_RE = re.compile(r"\baxios\s*\(\s*", re.IGNORECASE)
# `url:` or `"url":` / `'url':` inside an axios config object literal.
_AXIOS_URL_KEY_RE = re.compile(r"""['"]?url['"]?\s*:\s*""")


@dataclass(frozen=True)
class RouteCandidate:
    """One deduplicated candidate route."""

    route: str  # normalized route (template interpolations collapsed to "{param}")
    sources: tuple[str, ...]  # e.g. ("fetch_call", "relative_url") -- every way it was matched
    confidence: str  # "high" | "medium" | "low"
    is_api_prefixed: bool
    raw_examples: tuple[str, ...]  # up to a few original (pre-normalization) literal forms seen
    first_line: int | None


@dataclass(frozen=True)
class ExtractionResult:
    candidates: tuple[RouteCandidate, ...]
    scanned_chars: int
    truncated_input: bool
    truncated_raw_matches: bool
    truncated_results: bool


def _strip_query_and_fragment(path: str) -> str:
    for sep in ("?", "#"):
        idx = path.find(sep)
        if idx != -1:
            path = path[:idx]
    return path


def _is_noise(path: str) -> bool:
    if not path or path == "/":
        return True
    if len(path) > _MAX_ROUTE_LEN:
        return True
    if any(ch.isspace() for ch in path):
        return True
    lowered = path.lower()
    if lowered.startswith(_NOISE_PREFIXES):
        return True
    if any(substr in lowered for substr in _NOISE_SUBSTRINGS):
        return True
    bare = _strip_query_and_fragment(lowered)
    if bare.endswith(_NOISE_EXTENSIONS):
        return True
    # Protocol-relative ("//cdn.example.com/...") is an external host
    # reference, not a same-origin app route.
    if path.startswith("//"):
        return True
    return False


def _looks_like_relative_route(path: str) -> bool:
    """
    Conservative: must start with a single '/', contain only characters
    that are plausible in a URL path/query (letters, digits, and a small
    punctuation set), and not be pure noise. This intentionally rejects
    anything with spaces, quotes, or HTML/JS-looking content, since a
    false "route" that's actually a sentence fragment or a CSS selector
    is worse than a missed one for a conservative parser feeding a
    crawler.
    """
    if not path.startswith("/") or path.startswith("//"):
        return False
    if _is_noise(path):
        return False
    return bool(re.fullmatch(r"/[A-Za-z0-9_\-./{}%:@+~]*", path))


def _normalize_template_literal(raw: str) -> str:
    """Collapses ${...} interpolations to a literal '{param}' placeholder -- never evaluated."""
    return _TEMPLATE_EXPR_RE.sub("{param}", raw)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _unescape_simple(raw: str) -> str:
    # Minimal, conservative unescaping for the handful of sequences that
    # actually show up in URL-ish literals. Anything unrecognized is left
    # as-is rather than guessed at.
    return raw.replace("\\/", "/").replace('\\"', '"').replace("\\'", "'")


@dataclass
class _RawMatch:
    normalized_path: str
    raw_literal: str
    source: str
    line: int


def _iter_string_literals(text: str):
    """Yields (normalized_content, raw_content, quote_kind, start_index) for every string literal."""
    for match in _STRING_RE.finditer(text):
        if match.group("sq") is not None:
            raw = match.group("sq")
            kind = "single"
        elif match.group("dq") is not None:
            raw = match.group("dq")
            kind = "double"
        else:
            raw = match.group("bt")
            kind = "template"
        unescaped = _unescape_simple(raw)
        normalized = _normalize_template_literal(unescaped) if kind == "template" else unescaped
        yield normalized, unescaped, kind, match.start()


def _find_call_arg_literal(text: str, call_end_index: int) -> tuple[str, str, int] | None:
    """
    Given the index right after a call's opening '(', finds the first
    string literal that starts at or very near that position (allowing
    only whitespace/newlines in between) -- i.e. the literal is actually
    the first argument, not some unrelated string later in the file that
    the naive regex might otherwise associate with the call.
    """
    remainder = text[call_end_index : call_end_index + 4]  # small lookahead for whitespace-only gap
    # Walk forward past whitespace to find where the argument should start.
    i = call_end_index
    while i < len(text) and text[i].isspace():
        i += 1
        if i - call_end_index > 200:  # conservative bound; not a real arg if this far
            return None
    for kind, quote in (("single", "'"), ("double", '"'), ("template", "`")):
        if i < len(text) and text[i] == quote:
            m = _STRING_RE.match(text, i)
            if m:
                group_name = {"single": "sq", "double": "dq", "template": "bt"}[kind]
                raw = m.group(group_name)
                if raw is not None:
                    unescaped = _unescape_simple(raw)
                    normalized = _normalize_template_literal(unescaped) if kind == "template" else unescaped
                    return normalized, unescaped, i
    return None


def extract_route_candidates(
    js_text: str,
    max_results: int = DEFAULT_MAX_RESULTS,
) -> ExtractionResult:
    """
    Conservative, pure-text extraction of likely application/API routes
    from JavaScript source. No JS execution, no browser automation --
    every match comes from regex/string-literal inspection of the text
    exactly as given.

    Sources considered, each tagged in the returned candidate's
    `sources`:
      - "relative_url": any standalone string literal that looks like a
        same-origin path (starts with '/', plausible URL characters).
      - "fetch_call": the first-argument string literal of a `fetch(...)`
        call.
      - "axios_call": the first-argument string literal of
        `axios.get/post/put/delete/patch/head/options/request(...)`, or
        the `url:` value inside a bare `axios({...})` config object.

    `is_api_prefixed` is set when the route starts with a well-known API
    mount-point convention (/api/, /v1/, /graphql, etc) -- callers can
    use this to prioritize what the crawler visits first.

    Noise filtering drops static-asset extensions, non-HTTP pseudo-
    schemes (mailto:/tel:/javascript:/data:/blob:), protocol-relative
    URLs, known false-positive substrings (XML namespaces, sourcemap
    comments), whitespace-containing strings, and anything implausibly
    long.

    Results are capped at `max_results` (default 200), sorted by
    confidence then by how many distinct ways a route was referenced
    (a route seen via both a fetch call AND a bare relative-URL literal
    is a stronger signal than one seen only once) then by first
    appearance.
    """
    truncated_input = len(js_text) > _MAX_SCAN_CHARS
    text = js_text[:_MAX_SCAN_CHARS]

    raw_matches: list[_RawMatch] = []
    truncated_raw_matches = False

    def _add(normalized: str, raw: str, source: str, index: int) -> bool:
        nonlocal truncated_raw_matches
        if len(raw_matches) >= _MAX_RAW_MATCHES:
            truncated_raw_matches = True
            return False
        if _looks_like_relative_route(normalized):
            raw_matches.append(_RawMatch(normalized, raw, source, _line_of(text, index)))
        return True

    # 1. Every standalone string literal that looks like a relative route.
    for normalized, raw, _kind, start in _iter_string_literals(text):
        if not _add(normalized, raw, "relative_url", start):
            break

    # 2. fetch(...) calls -- first-argument literal only.
    for m in _FETCH_CALL_RE.finditer(text):
        found = _find_call_arg_literal(text, m.end())
        if found:
            normalized, raw, idx = found
            if not _add(normalized, raw, "fetch_call", idx):
                break

    # 3. axios.<method>(...) calls -- first-argument literal.
    for m in _AXIOS_METHOD_CALL_RE.finditer(text):
        found = _find_call_arg_literal(text, m.end())
        if found:
            normalized, raw, idx = found
            if not _add(normalized, raw, "axios_call", idx):
                break

    # 4. Bare axios({...}) config-object calls -- look for a `url:` key
    #    within a bounded window after the call, since this parser does
    #    not do real object-literal parsing.
    for m in _AXIOS_BARE_CALL_RE.finditer(text):
        window = text[m.end() : m.end() + 500]
        url_key_match = _AXIOS_URL_KEY_RE.search(window)
        if url_key_match:
            abs_index = m.end() + url_key_match.end()
            found = _find_call_arg_literal(text, abs_index)
            if found:
                normalized, raw, idx = found
                if not _add(normalized, raw, "axios_call", idx):
                    pass

    # --- Dedup + aggregate ---
    by_route: dict[str, dict] = {}
    for rm in raw_matches:
        entry = by_route.setdefault(
            rm.normalized_path,
            {"sources": set(), "raw_examples": [], "first_line": rm.line},
        )
        entry["sources"].add(rm.source)
        if len(entry["raw_examples"]) < 3 and rm.raw_literal not in entry["raw_examples"]:
            entry["raw_examples"].append(rm.raw_literal)
        entry["first_line"] = min(entry["first_line"], rm.line)

    def _confidence(route: str, sources: set[str]) -> str:
        api_prefixed = route.lower().startswith(_API_PREFIXES) or route.lower() in ("/graphql",)
        call_sourced = bool(sources & {"fetch_call", "axios_call"})
        if api_prefixed and call_sourced:
            return "high"
        if api_prefixed or call_sourced:
            return "medium"
        return "low"

    candidates = []
    for route, entry in by_route.items():
        sources = entry["sources"]
        api_prefixed = route.lower().startswith(_API_PREFIXES) or route.lower() == "/graphql"
        candidates.append(
            RouteCandidate(
                route=route,
                sources=tuple(sorted(sources)),
                confidence=_confidence(route, sources),
                is_api_prefixed=api_prefixed,
                raw_examples=tuple(entry["raw_examples"]),
                first_line=entry["first_line"],
            )
        )

    _confidence_rank = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(
        key=lambda c: (
            _confidence_rank[c.confidence],
            -len(c.sources),
            c.first_line if c.first_line is not None else 0,
            c.route,
        )
    )

    truncated_results = len(candidates) > max_results
    capped = tuple(candidates[:max_results])

    return ExtractionResult(
        candidates=capped,
        scanned_chars=len(text),
        truncated_input=truncated_input,
        truncated_raw_matches=truncated_raw_matches,
        truncated_results=truncated_results,
    )
