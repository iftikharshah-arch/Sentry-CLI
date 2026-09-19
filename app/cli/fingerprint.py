"""
Stable finding-identity fingerprints -- the gap flagged in
compare_core.py's docstring ("there is no finding ID in the current
schema"). `compare`, suppression/baselines, and formatters that want a
stable per-finding key all build against `fingerprint_for()` rather
than the (module_name, category, title, affected_url) heuristic
`compare_core.py` currently uses.

CANONICALIZATION SCHEME (documented precisely -- anyone consuming this
fingerprint needs to be able to reimplement it identically):

    fields, in this exact order:
        1. module_name
        2. finding.category
        3. finding.title
        4. finding.affected_url
        5. finding.parameter_name

    Each field is normalized before joining:
        - None            -> the literal empty string ""
        - non-None value  -> str(value), then:
              * .strip() (leading/trailing whitespace removed)
              * .casefold() (Unicode-aware lowercasing -- chosen over
                .lower() because it's the stdlib-recommended way to
                compare/normalize text case-insensitively, e.g. it
                correctly folds the German "ß" the way .lower() does
                not)
        - the empty string and a string containing only whitespace
          both normalize to "" (so `affected_url=""` and
          `affected_url=None` produce the SAME fingerprint -- both
          mean "no URL", and a caller shouldn't be able to change a
          finding's identity just by choosing "" over None)

    The 5 normalized fields are joined with the ASCII unit separator
    character "\\x1f" (chr(31)) between them -- NOT a printable
    character like "|" or ":", specifically because finding titles/
    URLs/parameter names are attacker-influenced (a malicious target's
    HTTP response can end up in FindingCandidate.title/affected_url --
    see app/engine/scanners/base.py's ThreatModel.md reference) and a
    printable separator could theoretically appear inside a field
    value and cause two different 5-tuples to canonicalize to the same
    string. "\\x1f" is exceedingly unlikely to appear in any of these
    fields and is the traditional stdlib-adjacent choice for exactly
    this purpose (it's what the "unit separator" control character is
    for).

    canonical_string = "\\x1f".join(normalized_fields)

    fingerprint = sha256(canonical_string.encode("utf-8")).hexdigest()[:16]

    16 hex characters (64 bits) is used rather than the full 64-char
    digest: this fingerprint's job is to distinguish findings *within
    one target's finding set* (at most a few hundred to a few thousand
    findings per scan), not to be a globally-unique, collision-proof
    identifier across every scan of every target ever run. 64 bits of
    a cryptographic hash gives a birthday-bound collision probability
    that's astronomically below the realistic finding-set sizes this
    tool will ever produce, while keeping the fingerprint short enough
    to be readable in a table column, a CSV cell, or a JUnit
    <testcase name="..."> attribute.

WHY THESE 5 FIELDS AND NOT OTHERS:
    severity, description, evidence, cvss_score, confidence, and every
    other FindingCandidate field are deliberately EXCLUDED from the
    canonical string. Those fields describe *how bad* or *how sure*
    the module is about a finding, and can legitimately change between
    two scans of the *same* underlying issue (e.g. a module might
    refine its confidence, or a description's wording might improve
    between tool versions) without that being a new/different finding.
    The 5 included fields describe *what the finding is and where* --
    the actual identity of the issue -- which is what "the same
    finding across two scans" should mean.

DETERMINISM: `fingerprint_for` is a pure function of its inputs (plus
stdlib `hashlib`, which has no external state) -- same module_name +
same finding field values -> same fingerprint, every time, on every
machine, forever (sha256 is not seeded/salted here). This is required:
a baseline/suppression file written today must still match a finding
produced by a scan run next year.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.engine.scanners.base import FindingCandidate

    from app.cli.models import CLIScanResult

_SEPARATOR = "\x1f"  # ASCII unit separator -- see module docstring
_DIGEST_LENGTH = 16  # hex chars (64 bits) -- see module docstring


def _normalize_field(value: object) -> str:
    """None, or any string, -> a normalized str per the documented scheme.

    None and "" (or whitespace-only strings) both normalize to "" so a
    finding's identity doesn't change based on which "absent" spelling
    a module happened to use.
    """
    if value is None:
        return ""
    text = str(value).strip().casefold()
    return text


def fingerprint_for(module_name: str, finding: "FindingCandidate") -> str:
    """A deterministic, stable identifier for "the same finding" across
    two independent scans of the same target.

    See this module's docstring for the exact canonicalization scheme.
    Stdlib-only (hashlib), no I/O, no randomness -- safe to call as
    often as needed, including once per finding for a whole
    CLIScanResult (see `annotate_result` below).
    """
    fields = (
        module_name,
        finding.category,
        finding.title,
        finding.affected_url,
        finding.parameter_name,
    )
    canonical_string = _SEPARATOR.join(_normalize_field(f) for f in fields)
    digest = hashlib.sha256(canonical_string.encode("utf-8")).hexdigest()
    return digest[:_DIGEST_LENGTH]


def annotate_result(result: "CLIScanResult") -> dict[str, str]:
    """Compute fingerprints for every finding in a CLIScanResult without
    modifying CLIScanResult/ModuleResult/FindingCandidate (all shared
    dataclasses this module doesn't own -- fingerprinting is a derived,
    computed value applied at the formatter/consumer layer, not a
    schema change).

    Keying scheme: the returned dict maps `id(finding)` (the finding
    object's CPython identity, i.e. its memory address for the
    lifetime of that object) -> its fingerprint.

    This is a deliberate, documented choice, not an accident:
      - It requires no change to FindingCandidate (no new field).
      - It's trivially correct for the intended use: a caller who has
        both `result` and one of its `finding` objects in hand at the
        same time (e.g. a formatter iterating `module.findings` right
        after calling `annotate_result(result)`) can look up
        `mapping[str(id(finding))]` and get the right fingerprint, because
        the finding objects making up `result` are not garbage
        collected out from under the caller while `result` itself is
        still referenced (module_results holds a live reference to
        every ModuleResult, which holds a live reference to every
        FindingCandidate).
      - It is EXPLICITLY NOT a durable, storable key: `id()` values are
        only meaningful for the lifetime of the objects in the current
        process and must never be persisted (written to a file,
        compared across process runs, used as a dict key loaded back
        later). Anyone needing a durable key must store the
        fingerprint STRING itself (the value at `mapping[str(id(finding))]`), never the
        `id()` key.
      - A caller who instead wants to fingerprint one finding at a
        time inline (e.g. while building a formatter's per-finding
        dict) can just call `fingerprint_for(module_name, finding)`
        directly and skip this function entirely -- `annotate_result`
        exists as a convenience for a caller that wants to enrich a
        whole CLIScanResult's findings at once, per this module's
        brief, not as the only way to get a fingerprint.

    Deterministic and side-effect-free: does not mutate `result` or
    any finding in it.
    """
    mapping: dict[str, str] = {}
    for module_result in result.module_results:
        module_name = module_result.module_name
        for finding in module_result.findings:
            mapping[str(id(finding))] = fingerprint_for(module_name, finding)
    return mapping
