import pytest

from app.engine.port_catalog import (
    PORT_GROUPS,
    available_groups,
    get_group,
    normalize_group_name,
)

# The exact legacy fast-mode list from
# app/engine/scanners/port_scanner.py (mode == "fast").
_LEGACY_FAST_PORTS = [
    21, 22, 25, 53, 80, 110, 143, 443, 445, 587,
    993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017,
]


class TestPortValidity:
    def test_all_ports_are_ints_in_valid_range(self):
        for name, ports in PORT_GROUPS.items():
            for port in ports:
                assert isinstance(port, int) and not isinstance(port, bool), (
                    f"{name} contains a non-int port: {port!r}"
                )
                assert 1 <= port <= 65535, f"{name} contains out-of-range port: {port}"


class TestGroupStability:
    def test_groups_are_tuples(self):
        for name, ports in PORT_GROUPS.items():
            assert isinstance(ports, tuple), f"{name} must be a tuple, got {type(ports)}"

    def test_groups_are_duplicate_free(self):
        for name, ports in PORT_GROUPS.items():
            assert len(ports) == len(set(ports)), f"{name} contains duplicate ports"

    def test_port_groups_mapping_is_stable_reference(self):
        # Re-importing / re-accessing yields the same tuples (identity-stable
        # module-level constants), guarding against accidental regeneration.
        from app.engine import port_catalog as pc

        assert PORT_GROUPS["fast"] is pc.FAST
        assert PORT_GROUPS["standard-extra"] is pc.STANDARD_EXTRA
        assert PORT_GROUPS["web"] is pc.WEB
        assert PORT_GROUPS["database"] is pc.DATABASE
        assert PORT_GROUPS["cloud-admin"] is pc.CLOUD_ADMIN
        assert PORT_GROUPS["high-value"] is pc.HIGH_VALUE


class TestFastGroupMatchesLegacy:
    def test_fast_matches_legacy_list_exactly(self):
        assert list(PORT_GROUPS["fast"]) == _LEGACY_FAST_PORTS

    def test_fast_preserves_order_not_just_membership(self):
        # Guards against a future edit that keeps the same *set* of ports
        # but silently reorders them (order matters: no set iteration for
        # output is a hard requirement).
        assert tuple(PORT_GROUPS["fast"]) == tuple(_LEGACY_FAST_PORTS)


class TestUnknownGroupsRejected:
    def test_get_group_rejects_unknown_name(self):
        with pytest.raises(KeyError):
            get_group("not-a-real-group")

    def test_get_group_rejects_empty_string(self):
        with pytest.raises(KeyError):
            get_group("")

    def test_normalize_group_name_rejects_non_string(self):
        with pytest.raises(TypeError):
            normalize_group_name(123)  # type: ignore[arg-type]

    def test_normalize_group_name_trims_and_lowercases(self):
        assert normalize_group_name("  FAST  ") == "fast"
        assert normalize_group_name("Standard-Extra") == "standard-extra"

    def test_get_group_is_case_and_whitespace_insensitive(self):
        assert get_group(" Fast ") == PORT_GROUPS["fast"]
        assert get_group("HIGH-VALUE") == PORT_GROUPS["high-value"]


class TestAvailableGroups:
    def test_available_groups_matches_port_groups_keys(self):
        assert set(available_groups()) == set(PORT_GROUPS.keys())

    def test_available_groups_is_sorted(self):
        names = available_groups()
        assert names == tuple(sorted(names))


class TestKeyExtraPortsInCorrectGroups:
    @pytest.mark.parametrize(
        "port",
        [1521, 2049, 2375, 2376, 3000, 5000, 5001, 5601, 5985, 5986,
         6443, 8000, 8008, 8081, 8088, 8181, 8443, 8888, 9000, 9001,
         9090, 9200, 9300, 11211, 15672, 50000],
    )
    def test_standard_extra_contains_expected_port(self, port):
        assert port in PORT_GROUPS["standard-extra"]

    def test_standard_extra_has_exactly_26_ports(self):
        assert len(PORT_GROUPS["standard-extra"]) == 26

    @pytest.mark.parametrize("port", [80, 443, 8080, 8443, 3000, 9090])
    def test_web_group_contains_expected_web_ports(self, port):
        assert port in PORT_GROUPS["web"]

    @pytest.mark.parametrize("port", [3306, 5432, 6379, 27017, 1433, 1521])
    def test_database_group_contains_expected_db_ports(self, port):
        assert port in PORT_GROUPS["database"]

    @pytest.mark.parametrize("port", [2375, 2376, 6443, 5985, 5986])
    def test_cloud_admin_group_contains_expected_ports(self, port):
        assert port in PORT_GROUPS["cloud-admin"]

    @pytest.mark.parametrize("port", [445, 3389, 6379, 27017, 15672])
    def test_high_value_group_contains_expected_ports(self, port):
        assert port in PORT_GROUPS["high-value"]

    def test_web_group_excludes_pure_database_ports(self):
        assert 3306 not in PORT_GROUPS["web"]
        assert 5432 not in PORT_GROUPS["web"]

    def test_database_group_excludes_pure_web_ports(self):
        assert 80 not in PORT_GROUPS["database"]
        assert 443 not in PORT_GROUPS["database"]
