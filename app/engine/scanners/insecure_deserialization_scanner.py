"""Safe, evidence-based detection of insecure-deserialization indicators.

Black-box deserialization testing is inherently limited: proving remote
code execution requires a gadget-chain payload (e.g. ysoserial), which
this module deliberately never sends (ThreatModel.md "safe scanning" /
FYP evidence-first rule -- no manufactured exploitation).

What this module *can* do safely, and does:

1. Passively fingerprint known serialization wire-formats (Java native
   serialization, .NET ``BinaryFormatter``, PHP ``serialize()``, Python
   ``pickle``) wherever session cookies or hidden form fields carry
   opaque blobs that decode to one of those formats. A value that
   decodes to a valid format-specific magic header is strong evidence
   the application is (de)serializing attacker-reachable data, even
   before any active check.

2. For the two formats where a *safe* active check exists (Java native
   serialization and PHP ``serialize()``), replay the exact value the
   server itself issued, but with a single byte corrupted deep enough
   in the stream that no new/attacker-chosen class or gadget is ever
   instantiated -- only the class the application already deserializes
   on every normal request. If the corrupted replay produces a
   deserialization-library-specific parse exception (not a generic
   error), that is strong corroborating evidence the value is actually
   fed into a deserializer server-side, not just an opaque session id.

   This is the same non-destructive "magic-bytes + corrupted replay"
   technique used by mainstream DAST tools (e.g. Burp's passive/active
   Java deserialization checks) precisely because it cannot execute
   attacker code: the corrupted byte is appended by us, not part of
   any known gadget chain, and the class being parsed is one the
   target already trusts and parses on its own.

3. For .NET ``BinaryFormatter`` and Python ``pickle``, only passive
   magic-byte/opcode detection is performed. No active replay is
   attempted for either format: ``pickle`` in particular begins
   executing opcodes (including ``GLOBAL``/``REDUCE``) as soon as the
   stream is walked, so there is no safe way to "corrupt and observe"
   without risking exactly the code execution this scanner must avoid.

Every finding this module emits is a *candidate indicator*, not a
confirmed vulnerability -- ``verification_status`` reflects that
distinction honestly (never "confirmed"; RCE-level exploitation is out
of scope by design).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Literal

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.engine.scanners.http_client import CappedResponse, determine_base_url, make_client, safe_get
from app.engine.security.target_validation import revalidate_before_connect


# ---------------------------------------------------------------------------
# Format signatures
# ---------------------------------------------------------------------------

_JAVA_MAGIC = b"\xac\xed\x00\x05"  # STREAM_MAGIC (0xACED) + STREAM_VERSION (5)
_DOTNET_BINARYFORMATTER_B64_PREFIX = "AAEAAAD/////"  # well-known BinaryFormatter header, base64

# Strict grammar for a *whole* PHP serialize() value -- deliberately not a
# loose substring search, since "a:2:" or similar can appear coincidentally
# in unrelated text. Anchored to the full value.
_PHP_SERIALIZED_RE = re.compile(
    r"^(?:"
    r"a:\d+:\{.*\}"  # array
    r"|O:\d+:\"[A-Za-z_][\w\\]*\":\d+:\{.*\}"  # object
    r"|s:\d+:\".*\";"  # string
    r"|i:-?\d+;"  # int
    r"|d:[0-9.eE+-]+;"  # float
    r"|b:[01];"  # bool
    r"|N;"  # null
    r")$",
    re.S,
)

_HIDDEN_FIELD_RE = re.compile(
    r'<input\b[^>]*\btype=["\']hidden["\'][^>]*\bname=["\']([^"\']+)["\'][^>]*\bvalue=["\']([^"\']*)["\']',
    re.I,
)
# Some markup orders value before name -- catch that ordering too.
_HIDDEN_FIELD_RE_ALT = re.compile(
    r'<input\b[^>]*\btype=["\']hidden["\'][^>]*\bvalue=["\']([^"\']*)["\'][^>]*\bname=["\']([^"\']+)["\']',
    re.I,
)

_KNOWN_JAVA_DESERIALIZING_COOKIE_NAMES = {"remembermie", "rememberme"}  # Apache Shiro-style, common misspelling guard

_JAVA_DESER_ERROR_SIGNATURES = [
    (re.compile(r"java\.io\.(?:StreamCorruptedException|OptionalDataException|InvalidClassException|EOFException)"),
     "Java java.io stream-format exception"),
    (re.compile(r"ObjectInputStream|readObject\(|readUnshared\(", re.I), "Java ObjectInputStream reference"),
    (re.compile(r"ClassNotFoundException"), "Java ClassNotFoundException during deserialization"),
    (re.compile(r"org\.apache\.shiro\.[\w.]*(?:Serial|Codec)", re.I), "Apache Shiro serializer/codec exception"),
]

_PHP_DESER_ERROR_SIGNATURES = [
    (re.compile(r"unserialize\(\):\s*Error at offset", re.I), "PHP unserialize() offset error"),
    (re.compile(r"Notice:\s*unserialize\(\)", re.I), "PHP unserialize() notice"),
    (re.compile(r"Fatal error:.*unserialize", re.I | re.S), "PHP unserialize() fatal error"),
]

_SERIALIZATION_CONTENT_TYPES = {
    "application/x-java-serialized-object",
    "application/x-www-form-urlencoded; charset=binaryformatter",  # defensive, rarely seen literally
}

_MAX_PAGES_INSPECTED = 8  # bound scan time; reuse prior recon rather than expanding this
_MAX_HIDDEN_FIELDS_PER_PAGE = 20


Format = Literal["java_native", "dotnet_binaryformatter", "php_serialize", "python_pickle"]


@dataclass(frozen=True)
class _Indicator:
    format: Format
    source: str  # e.g. "cookie:JSESSIONID" or "hidden_field:__state"
    page_url: str
    raw_value: str
    decoded_bytes: bytes | None  # None for php (text-native format)


# ---------------------------------------------------------------------------
# Decoding / classification helpers
# ---------------------------------------------------------------------------

def _b64_decode_maybe(value: str) -> bytes | None:
    candidate = value.strip()
    # cookies are frequently percent-encoded; undo the common case cheaply.
    if "%3D" in candidate or "%2B" in candidate or "%2F" in candidate:
        candidate = candidate.replace("%3D", "=").replace("%2B", "+").replace("%2F", "/")
    candidate = candidate.replace("-", "+").replace("_", "/")  # urlsafe base64 variant
    if len(candidate) < 8 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", candidate):
        return None
    padded = candidate + "=" * (-len(candidate) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except Exception:
        return None


def _looks_like_java_native(raw: bytes) -> bool:
    return len(raw) >= 6 and raw[:4] == _JAVA_MAGIC


def _looks_like_dotnet_binaryformatter(b64_text: str) -> bool:
    return b64_text.strip().startswith(_DOTNET_BINARYFORMATTER_B64_PREFIX)


def _looks_like_python_pickle(raw: bytes) -> bool:
    # PROTO opcode (0x80) + protocol byte 0-5, ending in STOP (0x2e = b'.').
    # Requiring both ends reduces false positives on arbitrary binary blobs.
    return len(raw) >= 4 and raw[0] == 0x80 and raw[1] in range(0, 6) and raw[-1:] == b"."


def _looks_like_php_serialized(text: str) -> bool:
    return bool(_PHP_SERIALIZED_RE.match(text.strip()))


def _classify(value: str) -> tuple[Format, bytes | None] | None:
    if not value or len(value) < 8:
        return None
    if _looks_like_php_serialized(value):
        return "php_serialize", None
    decoded = _b64_decode_maybe(value)
    if decoded is None:
        return None
    if _looks_like_java_native(decoded):
        return "java_native", decoded
    if _looks_like_dotnet_binaryformatter(value):
        return "dotnet_binaryformatter", decoded
    if _looks_like_python_pickle(decoded):
        return "python_pickle", decoded
    return None


def _parse_first_cookie(set_cookie_header: str) -> tuple[str, str] | None:
    # CappedResponse.headers collapses repeated Set-Cookie headers into one
    # (see security_header_scanner's identical constraint) -- only the
    # first cookie in that collapsed value is reliably parseable here.
    first = set_cookie_header.split(",")[0] if "," in set_cookie_header else set_cookie_header
    pair = first.split(";", 1)[0].strip()
    if "=" not in pair:
        return None
    name, value = pair.split("=", 1)
    return name.strip(), value.strip()


def _extract_hidden_fields(html: str) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    for name, value in _HIDDEN_FIELD_RE.findall(html):
        fields.append((name, value))
    for value, name in _HIDDEN_FIELD_RE_ALT.findall(html):
        fields.append((name, value))
    return fields[:_MAX_HIDDEN_FIELDS_PER_PAGE]


def _corrupt_java_payload(raw: bytes) -> bytes | None:
    """Flip the trailing byte only. Preserves STREAM_MAGIC/VERSION and the
    already-trusted classdesc that precedes it, so no new class is ever
    named -- guarantees a stream-format exception, not code execution."""
    if len(raw) < 8:
        return None
    corrupted = bytearray(raw)
    corrupted[-1] ^= 0xFF
    return bytes(corrupted)


def _corrupt_php_payload(text: str) -> str | None:
    """Bump the first declared length prefix by 1, breaking the value's
    internal length-accounting so unserialize() fails to parse -- the
    class/array named is unchanged, so nothing new is instantiated."""
    match = re.search(r":(\d+):", text)
    if not match:
        return None
    start, end = match.span(1)
    bumped = str(int(match.group(1)) + 1)
    return text[:start] + bumped + text[end:]


def _content_type(response: CappedResponse) -> str:
    return response.headers.get("content-type", "").split(";", 1)[0].strip().lower()


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class InsecureDeserializationScanner(ScannerModule):
    name = "insecure_deserialization_scanner"

    async def run(self, context: ScanContext) -> ModuleResult:
        await revalidate_before_connect(context.target_value)

        findings: list[FindingCandidate] = []
        indicators_seen: list[dict] = []
        active_probes: list[dict] = []
        pages_inspected: list[str] = []

        async with make_client(context) as client:
            base_url = await determine_base_url(client, context.target_value, context=context)
            baseline = await safe_get(client, f"{base_url}/", follow_redirects=True, context=context)
            if baseline is None:
                return ModuleResult(
                    module_name=self.name,
                    status=ModuleStatus.SUCCESS,
                    raw_data={"base_url": base_url, "indicators": [], "active_probes": []},
                    summary="No HTTP service reachable; no deserialization indicators checked.",
                )

            paths_to_check = ["/"] + self._candidate_paths(context)
            pages: dict[str, CappedResponse] = {"/": baseline}

            for path in paths_to_check[1:]:
                if len(pages) >= _MAX_PAGES_INSPECTED:
                    break
                url_path = path if path.startswith("/") else f"/{path}"
                response = await safe_get(client, f"{base_url}{url_path}", follow_redirects=False, context=context)
                if response is not None:
                    pages[url_path] = response

            seen_values: set[tuple[str, str]] = set()

            for url_path, response in pages.items():
                page_url = f"{base_url}{url_path}"
                pages_inspected.append(page_url)

                # Content-type negotiation indicator (informational only).
                if _content_type(response) in _SERIALIZATION_CONTENT_TYPES:
                    findings.append(self._content_type_finding(page_url, _content_type(response)))

                cookie_header = response.headers.get("set-cookie")
                candidates: list[tuple[str, str]] = []
                if cookie_header:
                    parsed = _parse_first_cookie(cookie_header)
                    if parsed:
                        candidates.append((f"cookie:{parsed[0]}", parsed[1]))

                if response.text and not response.truncated:
                    for field_name, field_value in _extract_hidden_fields(response.text):
                        candidates.append((f"hidden_field:{field_name}", field_value))

                for source, value in candidates:
                    dedup_key = (source, value[:64])
                    if dedup_key in seen_values or not value:
                        continue
                    seen_values.add(dedup_key)

                    classification = _classify(value)
                    if classification is None:
                        continue
                    fmt, decoded = classification
                    indicator = _Indicator(format=fmt, source=source, page_url=page_url,
                                            raw_value=value, decoded_bytes=decoded)
                    indicators_seen.append({
                        "format": fmt, "source": source, "page_url": page_url,
                        "value_length": len(value), "value_prefix": value[:24],
                    })

                    if fmt == "java_native":
                        finding, probe_record = await self._handle_java(client, response, indicator, url_path, context=context)
                        active_probes.append(probe_record)
                    elif fmt == "php_serialize":
                        finding, probe_record = await self._handle_php(client, response, indicator, url_path, context=context)
                        active_probes.append(probe_record)
                    else:
                        finding = self._passive_only_finding(indicator)

                    findings.append(finding)

        summary = (
            f"{len(indicators_seen)} serialized-object indicator(s) found across "
            f"{len(pages_inspected)} page(s) inspected; {len(active_probes)} safe active "
            f"probe(s) attempted; {len(findings)} finding(s) raised."
        )

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "base_url": base_url,
                "pages_inspected": pages_inspected,
                "indicators": indicators_seen,
                "active_probes": active_probes,
            },
            summary=summary,
            findings=findings,
        )

    # -- recon reuse -------------------------------------------------------

    @staticmethod
    def _candidate_paths(context: ScanContext) -> list[str]:
        """Reuse paths other modules already discovered instead of
        re-enumerating them (SHARED_CONTEXT "existing results should be
        reused"). Prefer paths a human/browser would actually load (HTML
        pages), since that's where cookies/hidden fields live."""
        paths: list[str] = []

        dir_result = context.prior_results.get("directory_scanner")
        if dir_result is not None:
            for entry in dir_result.raw_data.get("found", []):
                if entry.get("classification") in {"accessible", "redirected"}:
                    paths.append(f"/{entry['path']}")

        robots_result = context.prior_results.get("robots_scanner")
        if robots_result is not None:
            for entry in robots_result.raw_data.get("disallowed_paths", []) or []:
                if isinstance(entry, str):
                    paths.append(entry if entry.startswith("/") else f"/{entry}")

        # de-dupe, preserve order
        deduped: list[str] = []
        for p in paths:
            if p not in deduped:
                deduped.append(p)
        return deduped[: _MAX_PAGES_INSPECTED - 1]

    # -- active verification -------------------------------------------------

    async def _handle_java(
        self, client, response: CappedResponse, indicator: _Indicator, url_path: str,
        context: ScanContext | None = None,
    ) -> tuple[FindingCandidate, dict]:
        source_kind, source_name = indicator.source.split(":", 1)
        assert source_kind == "cookie" or source_kind == "hidden_field"

        probe_record = {"format": "java_native", "source": indicator.source, "attempted": False, "result": "not_attempted"}

        is_shiro_like = source_name.lower() in _KNOWN_JAVA_DESERIALIZING_COOKIE_NAMES

        if source_kind != "cookie" or indicator.decoded_bytes is None:
            # No safe replay channel for a hidden form field, since every
            # scanner in this codebase is GET-only by design; report the
            # passive indicator honestly without an unattempted claim.
            return self._passive_only_finding(indicator, extra_note=(
                "Shiro-style cookie name observed; " if is_shiro_like else ""
            ) + "no active probe performed (value observed in a form field, not a cookie the "
                "scanner can safely replay with GET-only requests)."), probe_record

        corrupted = _corrupt_java_payload(indicator.decoded_bytes)
        if corrupted is None:
            return self._passive_only_finding(indicator), probe_record

        corrupted_b64 = base64.b64encode(corrupted).decode("ascii")
        probe_record["attempted"] = True

        probe_response = await safe_get(
            client, indicator.page_url, follow_redirects=False,
            headers={"Cookie": f"{source_name}={corrupted_b64}"},
            context=context,
        )
        if probe_response is None or not probe_response.text:
            probe_record["result"] = "no_response"
            return self._passive_only_finding(indicator), probe_record

        matched = [label for pattern, label in _JAVA_DESER_ERROR_SIGNATURES if pattern.search(probe_response.text)]
        if matched:
            probe_record["result"] = "matched_deserialization_error"
            probe_record["matched_signatures"] = matched
            severity = "high" if is_shiro_like else "medium"
            return FindingCandidate(
                category="insecure_deserialization",
                title=f"Probable Java deserialization of cookie '{source_name}'",
                description=(
                    f"The cookie '{source_name}' decodes to Java native serialization "
                    f"(magic bytes AC ED 00 05). Replaying the server's own value with a "
                    "single trailing byte corrupted (no attacker-chosen class introduced) "
                    f"produced a response matching known deserialization error signatures: "
                    f"{', '.join(matched)}. This corroborates that the value is fed into a "
                    "Java deserializer on this endpoint. It does NOT prove remote code "
                    "execution -- that would require a gadget-chain payload, which this "
                    "scanner deliberately never sends. Manual verification (e.g. a "
                    "controlled ysoserial test in an authorized environment) is required "
                    "before treating this as exploitable."
                    + (" The cookie name matches the pattern used by Apache Shiro's "
                       "'rememberMe' feature, a format with a well-documented history of "
                       "deserialization CVEs when a static/guessable encryption key is used."
                       if is_shiro_like else "")
                ),
                severity=severity,
                evidence=(
                    f"Cookie '{source_name}' base64-decodes to bytes starting AC ED 00 05 "
                    f"(Java STREAM_MAGIC/STREAM_VERSION); corrupted-replay GET {indicator.page_url} "
                    f"-> HTTP {probe_response.status_code}; matched: {', '.join(matched)}"
                ),
                cvss_score=None,
                confidence="medium",
                verification_status="suspected",
                finding_type="vulnerability",
                manual_verification_required=True,
                detection_method="Magic-byte fingerprint + non-destructive corrupted-byte replay (no gadget chain sent)",
                affected_url=indicator.page_url,
                parameter_name=source_name,
                root_cause_key="insecure_deserialization_java_native",
            ), probe_record

        probe_record["result"] = "no_signature_match"
        return self._passive_only_finding(
            indicator,
            extra_note="Active replay was attempted but produced no deserialization-specific "
                       "error signature (server may fail closed generically, or the class may "
                       "tolerate corrupted trailing data).",
        ), probe_record

    async def _handle_php(
        self, client, response: CappedResponse, indicator: _Indicator, url_path: str,
        context: ScanContext | None = None,
    ) -> tuple[FindingCandidate, dict]:
        source_kind, source_name = indicator.source.split(":", 1)
        probe_record = {"format": "php_serialize", "source": indicator.source, "attempted": False, "result": "not_attempted"}

        if source_kind != "cookie":
            return self._passive_only_finding(indicator, extra_note=(
                "no active probe performed (value observed in a form field, not a cookie the "
                "scanner can safely replay with GET-only requests)."
            )), probe_record

        corrupted = _corrupt_php_payload(indicator.raw_value)
        if corrupted is None:
            return self._passive_only_finding(indicator), probe_record

        probe_record["attempted"] = True
        probe_response = await safe_get(
            client, indicator.page_url, follow_redirects=False,
            headers={"Cookie": f"{source_name}={corrupted}"},
            context=context,
        )
        if probe_response is None or not probe_response.text:
            probe_record["result"] = "no_response"
            return self._passive_only_finding(indicator), probe_record

        matched = [label for pattern, label in _PHP_DESER_ERROR_SIGNATURES if pattern.search(probe_response.text)]
        if matched:
            probe_record["result"] = "matched_deserialization_error"
            probe_record["matched_signatures"] = matched
            return FindingCandidate(
                category="insecure_deserialization",
                title=f"Probable PHP unserialize() of cookie '{source_name}'",
                description=(
                    f"The cookie '{source_name}' matches PHP's serialize() text grammar. "
                    "Replaying the server's own value with a length prefix incremented by one "
                    "(no attacker-chosen class/object introduced) produced a response matching "
                    f"known unserialize() error signatures: {', '.join(matched)}. This "
                    "corroborates that the value is passed to unserialize() server-side. It "
                    "does NOT prove exploitability -- that depends on which classes/gadgets "
                    "are autoloadable on the target, which this scanner does not probe for. "
                    "Manual review of reachable magic methods (__wakeup, __destruct) is "
                    "required before treating this as exploitable."
                ),
                severity="medium",
                evidence=(
                    f"Cookie '{source_name}' matches PHP serialize() grammar; corrupted-length "
                    f"replay GET {indicator.page_url} -> HTTP {probe_response.status_code}; "
                    f"matched: {', '.join(matched)}"
                ),
                cvss_score=None,
                confidence="medium",
                verification_status="suspected",
                finding_type="vulnerability",
                manual_verification_required=True,
                detection_method="Serialize() grammar match + non-destructive length-corruption replay",
                affected_url=indicator.page_url,
                parameter_name=source_name,
                root_cause_key="insecure_deserialization_php",
            ), probe_record

        probe_record["result"] = "no_signature_match"
        return self._passive_only_finding(
            indicator,
            extra_note="Active replay was attempted but produced no unserialize()-specific "
                       "error signature.",
        ), probe_record

    # -- shared finding builders --------------------------------------------

    @staticmethod
    def _passive_only_finding(indicator: _Indicator, extra_note: str = "") -> FindingCandidate:
        format_labels = {
            "java_native": "Java native serialization",
            "dotnet_binaryformatter": ".NET BinaryFormatter serialization",
            "php_serialize": "PHP serialize()",
            "python_pickle": "Python pickle",
        }
        label = format_labels[indicator.format]
        source_kind, source_name = indicator.source.split(":", 1)
        no_active_probe_reason = {
            "dotnet_binaryformatter": (
                "No active probe is performed for .NET BinaryFormatter: even a minimally "
                "corrupted stream can reach type-resolution logic before failing, and this "
                "scanner does not have enough confidence in a zero-side-effect corruption "
                "strategy for this format to attempt one."
            ),
            "python_pickle": (
                "No active probe is performed for Python pickle: unpickling begins executing "
                "stream opcodes (including GLOBAL/REDUCE) as soon as parsing starts, so there "
                "is no safe way to send a modified stream and only observe an error."
            ),
        }.get(indicator.format, "")

        description = (
            f"The {source_kind} '{source_name}' on {indicator.page_url} decodes to a byte "
            f"pattern consistent with {label} (format-specific magic bytes/grammar matched). "
            "This is a passive indicator only: it shows the value's *shape*, not that the "
            f"server actually deserializes it. {no_active_probe_reason} {extra_note}".strip()
        )

        return FindingCandidate(
            category="insecure_deserialization",
            title=f"Possible {label} data in {source_kind} '{source_name}'",
            description=description,
            severity="low",
            evidence=(
                f"{source_kind} '{source_name}' value ({len(indicator.raw_value)} chars, "
                f"prefix '{indicator.raw_value[:24]}...') matches {label} format signature"
            ),
            cvss_score=None,
            confidence="low",
            verification_status="unverified_indicator",
            finding_type="vulnerability",
            manual_verification_required=True,
            detection_method=f"Passive magic-byte/grammar fingerprint for {label}",
            affected_url=indicator.page_url,
            parameter_name=source_name,
            root_cause_key=f"insecure_deserialization_{indicator.format}",
        )

    @staticmethod
    def _content_type_finding(page_url: str, content_type: str) -> FindingCandidate:
        return FindingCandidate(
            category="insecure_deserialization",
            title="Endpoint negotiates a native-serialization content type",
            description=(
                f"{page_url} responded with Content-Type '{content_type}'. Serving native "
                "object-serialization formats over HTTP is a strong prerequisite for "
                "deserialization attack surface if any client-supplied data is later fed "
                "back through the same deserializer. This alone is not a vulnerability."
            ),
            severity="info",
            evidence=f"GET {page_url} -> Content-Type: {content_type}",
            cvss_score=None,
            confidence="high",
            verification_status="informational",
            finding_type="informational",
            manual_verification_required=False,
            detection_method="Response Content-Type header inspection",
            affected_url=page_url,
            root_cause_key="insecure_deserialization_content_type",
        )
