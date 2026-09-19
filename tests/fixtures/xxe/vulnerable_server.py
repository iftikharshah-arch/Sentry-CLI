"""
Deliberately XXE-vulnerable fixture server -- stdlib only.

## IMPORTANT CAVEAT -- read this before trusting anything below

Python's real stdlib XML parsers (`xml.etree.ElementTree`,
`xml.dom.minidom`, `xml.sax`) do **not** resolve external entities by
default. This has been true since the CVE-2013-0340 mitigations
landed in `pyexpat` (the C library all three of those modules sit on
top of) -- calling `xml.etree.ElementTree.fromstring()` on XML
containing a `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`
declaration does NOT read that file; the entity reference is simply
left unexpanded or raises, depending on version. **A server built by
calling the normal, convenient stdlib XML APIs on untrusted input is
not vulnerable to classic XXE out of the box.**

So a "real" stdlib XXE demo requires deliberately dropping to the
low-level, less-commonly-used `xml.parsers.expat` API and manually
implementing external entity resolution -- which is exactly what this
file does below, via a small hand-rolled `<!ENTITY ... SYSTEM "...">`
extraction step that runs BEFORE any real XML parsing happens. This is
an honest, working reproduction of the vulnerability *class* (an
application layer that resolves user-referenced external entities and
substitutes their content into the document), but it does **not**
reflect a bug in Python's stdlib itself -- it reflects what a
genuinely misconfigured real-world parser does (e.g. `lxml` with
`resolve_entities=True`, a Java `DocumentBuilderFactory` with external
entities left enabled, or -- as here -- custom code that manually
resolves entities instead of relying on the (safe-by-default) standard
API). If a scanner's XXE detection assumes "any XML endpoint might be
vulnerable," this fixture is a fair test; if it needs to reproduce
XXE against a parser exercised through its normal high-level API, this
fixture cannot do that using pure stdlib -- use the Tier 1 Docker
targets (WebGoat's XXE lesson, which uses a real vulnerable parser
configuration) instead. See `tests/fixtures/README.md`.

## The vulnerability (as implemented here)

`POST /parse` with an XML body. Before real parsing:
1. A regex extracts any `<!ENTITY name SYSTEM "file:///path">`
   declaration in the body's DOCTYPE.
2. For each one found, the referenced file is read from disk with NO
   path restriction whatsoever (the vulnerability), and every `&name;`
   occurrence elsewhere in the body is replaced with that file's
   contents.
3. The now-substituted document is parsed normally with
   `xml.etree.ElementTree` (safe at this point -- it's just plain XML
   with no remaining entity references) and each element's text is
   returned in the response.

## Known-vulnerable request (ground truth for accuracy testing)

```
POST /parse
Content-Type: application/xml

<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///tmp/xxe_fixture_secret.txt">]>
<root><data>&xxe;</data></root>
```

-> response body contains the literal contents of
`/tmp/xxe_fixture_secret.txt` (this file is created by the fixture
itself on startup, containing a known marker string, specifically so
a test doesn't need real sensitive files on disk to prove the read
happened -- see `_ensure_secret_file()` below).

## Known-safe request

```
POST /parse
Content-Type: application/xml

<root><data>hello</data></root>
```

-> response body contains `hello`, no DOCTYPE/ENTITY present, nothing
to substitute.
"""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

SECRET_FILE_PATH = "/tmp/xxe_fixture_secret.txt"
SECRET_MARKER = "XXE_FIXTURE_SECRET_MARKER_a1b2c3"

ENTITY_DECL_RE = re.compile(
    r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file://(/[^"]*)"\s*>'
)


def _ensure_secret_file() -> None:
    """Creates a known, fixture-owned file containing a known marker,
    so a test can confirm disclosure happened without needing a real
    sensitive file to exist on the machine running this fixture."""
    if not os.path.exists(SECRET_FILE_PATH):
        with open(SECRET_FILE_PATH, "w") as f:
            f.write(SECRET_MARKER + "\n")


_ensure_secret_file()


def _resolve_external_entities(xml_text: str) -> str:
    """THE VULNERABILITY: reads any file referenced by a `SYSTEM
    "file://..."` entity declaration, with no path restriction, and
    substitutes it into the document wherever that entity is
    referenced. A real fix simply never does this -- see
    hardened_server.py's `_reject_doctype()`."""
    declared = dict(ENTITY_DECL_RE.findall(xml_text))
    if not declared:
        return xml_text

    resolved = xml_text
    for name, path in declared.items():
        try:
            with open(path, "r", errors="replace") as f:
                content = f.read()
        except OSError as exc:
            content = f"[error reading {path}: {exc}]"
        resolved = resolved.replace(f"&{name};", content)

    # Strip the DOCTYPE/ENTITY declaration itself so the substituted
    # document is now plain, entity-free XML that ElementTree (safe
    # for ordinary XML) can parse normally.
    resolved = re.sub(r"<!DOCTYPE[^>]*\[[^\]]*\]>", "", resolved)
    return resolved


class VulnerableXXEHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._respond(200, "ok\n", content_type="text/plain")
        else:
            self._respond(404, "not found\n", content_type="text/plain")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/parse":
            self._respond(404, "not found\n", content_type="text/plain")
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")

        substituted = _resolve_external_entities(raw_body)

        try:
            root = ET.fromstring(substituted)
        except ET.ParseError as exc:
            self._respond(400, f"XML parse error: {exc}\n", content_type="text/plain")
            return

        texts = [elem.text for elem in root.iter() if elem.text and elem.text.strip()]
        body = "\n".join(texts) + "\n"
        self._respond(200, body, content_type="text/plain")

    def _respond(self, status: int, body: str, *, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


if __name__ == "__main__":
    from tests.fixtures.common import ManagedServer

    with ManagedServer(VulnerableXXEHandler, port=8905) as server:
        server.serve_forever_blocking()
