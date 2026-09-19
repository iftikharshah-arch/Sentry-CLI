"""
Tests for app/scanners/registry.py.

Real pytest-collectible tests (below) cannot execute in this sandbox
-- registry.py transitively imports every scanner, several of which
need Settings (pydantic). Supplementing with a dependency-free static
check (same technique as test_ws_broadcast_field_names.py, which
genuinely caught a real bug that way) that IS executable anywhere,
covering the specific risk this file exists to catch: a scanner's own
`name` class attribute silently diverging from the dict key it's
registered under in REGISTRY, which would desync `scan_modules.module_name`
from what the orchestrator thinks it's running.

Claude 5 / Vulnerability Research note: `_SCANNERS_DIR` previously had
one extra `.parent` and resolved to `backend/backend/app/scanners` --
a duplicated copy of this directory that ships inside the same zip
(see backend/backend/, byte-identical to backend/ at the time of
writing). Because that duplicate was untouched, the static test below
was silently checking stale content instead of the real,
just-edited registry.py; harmless while both copies stayed identical,
but it would have masked a real drift the moment only one of them was
edited -- exactly what this change does. Fixed to point at the real
`backend/app/scanners`. The duplicate directory itself was left alone
(out of scope for this task, and not owned by any single module).
"""

import re
from pathlib import Path

_SCANNERS_DIR = Path(__file__).parent.parent.parent / "app" / "scanners"


class TestRegistryCompleteness:
    def test_every_module_in_execution_order_is_registered(self):
        from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY

        for module_name in MODULE_EXECUTION_ORDER:
            assert module_name in REGISTRY, f"'{module_name}' is in MODULE_EXECUTION_ORDER but not REGISTRY"

    def test_every_registered_module_is_in_execution_order(self):
        from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY

        for module_name in REGISTRY:
            assert module_name in MODULE_EXECUTION_ORDER, f"'{module_name}' is in REGISTRY but not MODULE_EXECUTION_ORDER"

    def test_execution_order_has_no_duplicates(self):
        from app.engine.scanners.registry import MODULE_EXECUTION_ORDER

        assert len(MODULE_EXECUTION_ORDER) == len(set(MODULE_EXECUTION_ORDER))

    def test_exactly_twenty_three_modules(self):
        """13 original + 3 added by Claude 5 / Vulnerability Research
        (open_redirect_scanner, email_security_scanner, api_security_scanner)
        + 7 added by the parallel vulnerability-scanner-expansion pass
        (csrf_scanner, ssrf_scanner, idor_scanner, command_injection_scanner,
        xxe_scanner, ssti_scanner, insecure_deserialization_scanner). CVE
        technology-matching (that expansion's 8th assignment) is deliberately
        not here -- it's an orchestrator-level step, not a ScannerModule; see
        INTEGRATION_REPORT.md."""
        from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY

        assert len(MODULE_EXECUTION_ORDER) == 23
        assert len(REGISTRY) == 23

    def test_every_registered_instance_is_a_scanner_module(self):
        from app.engine.scanners.base import ScannerModule
        from app.engine.scanners.registry import REGISTRY

        for module_name, instance in REGISTRY.items():
            assert isinstance(instance, ScannerModule), f"REGISTRY['{module_name}'] is not a ScannerModule instance"

    def test_dict_key_matches_instance_own_name_attribute(self):
        """
        The one bug this file most needs to catch: a scanner registered
        under a dict key that doesn't match its own `.name` attribute.
        If DNSScanner().name were "dns_scan" instead of "dns_scanner"
        but still keyed as "dns_scanner" in REGISTRY, this would catch
        it -- nothing else in the codebase cross-checks this.
        """
        from app.engine.scanners.registry import REGISTRY

        for dict_key, instance in REGISTRY.items():
            assert instance.name == dict_key, (
                f"REGISTRY key '{dict_key}' does not match its instance's own "
                f"name attribute ('{instance.name}') -- these must be identical."
            )


class TestRegistrySourceStatic:
    """Dependency-free versions of the checks above -- genuinely executable in any environment, no imports needed."""

    def test_registry_keys_match_execution_order_in_source(self):
        source = (_SCANNERS_DIR / "registry.py").read_text()

        order_match = re.search(r"MODULE_EXECUTION_ORDER[^=]*=\s*\[(.*?)\]", source, re.DOTALL)
        registry_match = re.search(r"REGISTRY[^=]*=\s*\{(.*?)\}", source, re.DOTALL)
        assert order_match and registry_match, "Could not locate MODULE_EXECUTION_ORDER/REGISTRY in source -- file structure may have changed."

        order_items = set(re.findall(r'"([a-z_]+)"', order_match.group(1)))
        registry_keys = set(re.findall(r'"([a-z_]+)":', registry_match.group(1)))

        assert order_items == registry_keys, (
            f"Mismatch between MODULE_EXECUTION_ORDER and REGISTRY keys.\n"
            f"In order but not registry: {order_items - registry_keys}\n"
            f"In registry but not order: {registry_keys - order_items}"
        )
        assert len(order_items) == 23
