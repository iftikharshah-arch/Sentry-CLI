"""
Shared default-credential pairs list -- Round 4 PARALLELISM PROTOCOL.

Owned by Prompt 5 (default_credential_scanner.py). Finished as the
FIRST task of that prompt, ahead of default_credential_scanner.py's
own logic, because Prompt 2 (exposed_service_scanner) and Prompt 8
(ftp_scanner) build against this exact signature in parallel and
can't get a correct result without it landing on time. See
ROUND4_PROMPTS_new_modules.md's "PARALLELISM PROTOCOL" section for
the full reasoning -- nobody waits, the contract is:

    def common_credential_pairs(service: str | None = None) -> list[tuple[str, str]]

Deliberately stdlib-only (no imports at all beyond `__future__`) and
zero I/O -- this is a small, curated "10-15 most common defaults"
list, not a brute-force wordlist or a comprehensive credential
database. Every module that consumes this (default_credential_scanner,
exposed_service_scanner, ftp_scanner) is expected to cap how many of
the returned pairs it actually tries; this function itself does no
capping, ordering is the only signal it offers.

Ordering: roughly by real-world prevalence across public default-
credential audits (admin/admin and admin/password are consistently
the two most commonly observed defaults), since a caller that only
tries the first N pairs should see the most likely-to-succeed pairs
first.

`service` parameter: only narrows the list where there's a well-known,
specific default worth prioritizing. Today that's just "ftp" --
anonymous/anonymous is the single most common FTP default and is
worth trying before the general web-app-oriented list. For every
other value, including None or any value this module has no real
confidence about, the same general list is returned unchanged rather
than inventing a plausible-sounding but unverified service-specific
list. This is a deliberate scope choice (see
ROUND4_PROMPTS_new_modules.md Prompt 5: "if you don't have strong
service-specific knowledge for a given value, returning the same
general list regardless of `service` is fine; document that choice
rather than inventing overly-specific lists you're not confident
about"), not an oversight -- do not add more service branches to this
function without the same level of confidence backing them.
"""

from __future__ import annotations

# General-purpose defaults, applicable to HTTP login forms and most
# other password-based services. Kept short and well-known on purpose
# -- 14 pairs, not a wordlist.
_GENERAL_PAIRS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("root", "root"),
    ("root", "toor"),
    ("administrator", "administrator"),
    ("admin", "admin123"),
    ("admin", "12345"),
    ("admin", "letmein"),
    ("admin", "changeme"),
    ("root", ""),
    ("user", "user"),
    ("test", "test"),
    ("guest", "guest"),
]

# FTP-specific priority pairs, tried before the general list when
# service="ftp". anonymous/anonymous (RFC 1635's own convention for
# anonymous FTP) is by far the most common real-world FTP default.
_FTP_PRIORITY_PAIRS: list[tuple[str, str]] = [
    ("anonymous", "anonymous"),
    ("anonymous", ""),
    ("ftp", "ftp"),
]


def common_credential_pairs(service: str | None = None) -> list[tuple[str, str]]:
    """Return a small, ordered list of (username, password) pairs.

    service="ftp" prioritizes anonymous-login-style pairs ahead of the
    general list. Any other value (including None) returns the general
    list unchanged -- see module docstring for why this isn't
    over-specialized further.
    """
    if service is not None and service.strip().lower() == "ftp":
        seen: set[tuple[str, str]] = set()
        ordered: list[tuple[str, str]] = []
        for pair in (*_FTP_PRIORITY_PAIRS, *_GENERAL_PAIRS):
            if pair not in seen:
                seen.add(pair)
                ordered.append(pair)
        return ordered
    return list(_GENERAL_PAIRS)
