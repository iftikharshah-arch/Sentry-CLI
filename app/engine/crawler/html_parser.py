"""Pure HTML parsing for a future bounded, asynchronous crawler.

Scope, deliberately narrow: this module does no network I/O and knows
nothing about httpx, ScanContext, or the ScannerModule contract. It
takes an HTML string plus the URL it was fetched from and returns
structured, same-origin, deduplicated, "safe to visit/submit"
candidates -- links to follow and forms to (at most) inspect. The
crawler that will be built around this decides fetch order,
concurrency, depth limits, and rate limiting; none of that belongs
here.

What this module does:
  - extract every <a href="..."> link on the page
  - extract every <form> and its method/action/inputs (name + type)
  - resolve every relative URL against the page's own URL
  - normalize URLs to a canonical form for same-origin comparison and
    deduplication (lowercase scheme/host, default-port collapsing,
    fragment stripped)
  - drop anything not http(s) (mailto:, tel:, javascript:, data:, ...)
  - drop anything off the starting origin (a crawler built on top of
    this stays same-site by construction, not by remembering to check)
  - drop anything that *looks* logout-shaped or destructive-shaped by
    path/query, so a bounded crawler doesn't accidentally log itself
    out mid-crawl or trigger a delete/deactivate/unsubscribe action as
    a side effect of "just visiting a link"

What this module deliberately does NOT do:
  - it does not fetch anything -- every function here takes html/url
    strings the caller already has
  - it does not decide crawl depth, visit order, or how many pages to
    fetch -- that's the crawler's job, not the parser's
  - it does not attempt to be a full browser DOM parser -- no
    JavaScript-rendered links, no <base href> tag following beyond
    what's given explicitly, no iframe/frame recursion
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

# --- Destructive/logout path heuristic --------------------------------------
#
# A crawler that treats "found a link" as "safe to follow" can log
# itself out, delete a resource, or trigger some other one-way action
# purely by visiting a GET link the target app didn't intend to be
# idempotent (a well-known, common real-world app mistake -- GET
# /logout is extremely common). This is a heuristic, keyword-based
# filter over the URL's path + query, not a guarantee: an app that
# names its logout endpoint something unrelated (e.g. /session/end)
# will not be caught by this list. Kept intentionally short and
# high-signal rather than exhaustive, in the same spirit as this
# codebase's other conservative wordlists (see
# app/engine/scanners/wordlists.py's docstring) -- false negatives
# here are far cheaper than a crawler that's too scared to crawl
# anything, and the crawler built on top of this can layer additional
# caution (e.g. never following POST-only actions, never re-deriving
# an already-authenticated form) beyond what this module filters.
_DESTRUCTIVE_KEYWORDS = (
    "logout", "log out", "signout", "sign out", "signoff", "sign off",
    "delete", "deleted", "deleting", "deletion",
    "destroy", "destroyed", "destroying",
    "remove", "removed", "removing", "removal",
    "deactivate", "deactivated", "deactivating", "deactivation",
    "unsubscribe", "unsubscribed", "unsubscribing",
    "revoke", "revoked", "revoking",
    "terminate", "terminated", "terminating", "termination",
    "purge", "purged", "purging",
    "wipe", "wiped", "wiping",
    "drop", "dropped", "dropping",
    "deauthorize", "deauthorized", "deauthorizing",
    "disconnect", "disconnected", "disconnecting",
    "cancel account", "close account", "delete account",
)
# Matched as whole tokens (word-boundary anchored on both ends, no
# suffix wildcard) against a space-normalized copy of the path+query
# (see _looks_destructive below) -- so "removeable-widget" or
# "dropdown-menu" do NOT match "remove"/"drop" (the token boundary
# requires the match to end exactly at "remove"/"drop", not partway
# through a longer word), while "widget/remove/42" or "?action=delete"
# do match, since those keywords appear as their own token.
_DESTRUCTIVE_PATTERN = re.compile(
    r"\b(?:" + "|".join(re.escape(keyword) for keyword in _DESTRUCTIVE_KEYWORDS) + r")\b"
)

_ALLOWED_SCHEMES = {"http", "https"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class FormInput:
    name: str
    type: str  # lowercased; defaults to "text" per HTML spec when absent


@dataclass(frozen=True)
class ParsedForm:
    method: str  # lowercased; defaults to "get" per HTML spec when absent
    action: str  # normalized, absolute, same-origin URL; "" if unresolved/excluded
    inputs: tuple[FormInput, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ParsedPage:
    links: tuple[str, ...]  # normalized, deduplicated, same-origin, non-destructive-looking
    forms: tuple[ParsedForm, ...]  # same-origin forms; destructive-looking actions dropped


def _normalize_path_for_keyword_match(path: str, query: str) -> str:
    combined = f"{path} {query}"
    return re.sub(r"[^a-z0-9]+", " ", combined.lower())


def looks_destructive(url: str) -> bool:
    """
    True if the URL's path or query looks logout-shaped or
    destructive-shaped by keyword match (see _DESTRUCTIVE_KEYWORDS'
    docstring above for the honesty caveat: keyword heuristic, not a
    semantic guarantee).
    """
    parts = urlsplit(url)
    normalized = _normalize_path_for_keyword_match(parts.path, parts.query)
    return bool(_DESTRUCTIVE_PATTERN.search(normalized))


def get_origin(url: str) -> tuple[str, str, int] | None:
    """
    Returns (scheme, lowercased host, effective port) for http(s) URLs,
    collapsing the scheme's default port so http://example.com and
    http://example.com:80 compare equal. Returns None for non-http(s)
    schemes or a URL with no host (relative URLs must be resolved with
    normalize_url/urljoin before calling this).
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES or not parts.hostname:
        return None
    port = parts.port or _DEFAULT_PORTS[scheme]
    return scheme, parts.hostname.lower(), port


def is_same_origin(url: str, origin_url: str) -> bool:
    """True if `url` shares scheme+host+effective-port with `origin_url`."""
    a, b = get_origin(url), get_origin(origin_url)
    return a is not None and a == b


def normalize_url(url: str, base_url: str) -> str | None:
    """
    Resolves `url` against `base_url` (handles relative paths,
    protocol-relative URLs, and already-absolute URLs identically via
    urljoin), then returns a canonical string form for same-origin
    comparison and deduplication:
      - lowercased scheme and host
      - default port (80 for http, 443 for https) stripped
      - fragment stripped (the fragment never reaches the server, so
        two URLs differing only by fragment are the same request)
      - path and query left byte-for-byte as given -- both ARE
        server-visible and case/order can be meaningful, so this
        module does not guess at reordering or case-folding them

    Returns None for non-http(s) schemes (mailto:, tel:, javascript:,
    data:, ...) or a URL that fails to resolve to any host at all.
    """
    resolved = urljoin(base_url, url.strip())
    parts = urlsplit(resolved)
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES or not parts.hostname:
        return None
    port = parts.port
    host = parts.hostname.lower()
    netloc = host if port is None or port == _DEFAULT_PORTS[scheme] else f"{host}:{port}"
    if parts.username:
        # Rare in crawled links, but urlunsplit would otherwise silently
        # drop embedded userinfo -- surfaced explicitly instead of
        # normalizing it away, since a URL with embedded credentials is
        # itself scan-relevant, not just plumbing to discard.
        userinfo = parts.username if not parts.password else f"{parts.username}:{parts.password}"
        netloc = f"{userinfo}@{netloc}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


class _PageParser(HTMLParser):
    """
    Single-pass extraction of <a href> links and <form>/<input>
    structure. Handles both `<input ...>` and self-closing
    `<input ... />` the same way csrf_scanner.py's _FormParser does --
    HTMLParser routes the self-closing form through
    handle_startendtag, not handle_starttag.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.raw_links: list[str] = []
        self.raw_forms: list[dict] = []
        self._current_form: dict | None = None

    def _start(self, tag: str, attrs) -> None:
        tag = tag.lower()
        attrs_dict = {key.lower(): (value or "") for key, value in attrs}

        if tag == "a" and "href" in attrs_dict:
            self.raw_links.append(attrs_dict["href"])
        elif tag == "form":
            self._current_form = {
                "method": (attrs_dict.get("method") or "get").strip().lower() or "get",
                "action": attrs_dict.get("action", ""),
                "inputs": [],
            }
        elif tag in ("input", "select", "textarea", "button") and self._current_form is not None:
            input_type = attrs_dict.get("type")
            if input_type is None:
                # <select>/<textarea>/<button> have no `type` HTML attribute
                # in the same sense <input> does; label them by tag so the
                # crawler can still see the field exists, without inventing
                # a fake "text" default that misrepresents what's on the page.
                input_type = "submit" if (tag == "button" and (attrs_dict.get("type") or "submit").lower() == "submit") else tag
            self._current_form["inputs"].append(
                {"name": attrs_dict.get("name", ""), "type": (input_type or "text").strip().lower() or "text"}
            )

    def handle_starttag(self, tag: str, attrs) -> None:
        self._start(tag, attrs)

    def handle_startendtag(self, tag: str, attrs) -> None:
        self._start(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.raw_forms.append(self._current_form)
            self._current_form = None


def parse_html(html: str, page_url: str) -> ParsedPage:
    """
    Parses `html` (as fetched from `page_url`) into same-origin,
    deduplicated, non-destructive-looking links and forms.

    `page_url` doubles as both the base URL for resolving relative
    links/actions AND the origin a link/form action must match to be
    kept -- this module has no separate notion of "the site's origin"
    beyond "the origin of the page currently being parsed." A crawler
    that wants to allow multiple same-site hostnames (e.g. both
    example.com and www.example.com) makes that policy decision itself
    by calling this per-page and merging/relaxing results; this
    function stays strict and unopinionated about that broader policy.
    """
    parser = _PageParser()
    parser.feed(html)
    parser.close()

    seen_links: set[str] = set()
    links: list[str] = []
    for raw_href in parser.raw_links:
        normalized = normalize_url(raw_href, page_url)
        if normalized is None:
            continue
        if not is_same_origin(normalized, page_url):
            continue
        if looks_destructive(normalized):
            continue
        if normalized in seen_links:
            continue
        seen_links.add(normalized)
        links.append(normalized)

    forms: list[ParsedForm] = []
    for raw_form in parser.raw_forms:
        action_source = raw_form["action"] or page_url
        normalized_action = normalize_url(action_source, page_url)
        if normalized_action is None:
            continue
        if not is_same_origin(normalized_action, page_url):
            continue
        if looks_destructive(normalized_action):
            continue
        inputs = tuple(FormInput(name=i["name"], type=i["type"]) for i in raw_form["inputs"])
        forms.append(ParsedForm(method=raw_form["method"], action=normalized_action, inputs=inputs))

    return ParsedPage(links=tuple(links), forms=tuple(forms))
