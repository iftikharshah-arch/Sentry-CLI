"""Unit tests for app.engine.port_selection.parse_port_selector.

These tests exercise parsing/validation only: no sockets are opened and no
scan is invoked anywhere in this module.
"""

from __future__ import annotations

import pytest

from app.engine.port_catalog import PORT_GROUPS
from app.engine.port_selection import (
    MAX_PORT,
    MAX_RANGE_SIZE,
    MIN_PORT,
    PortSelectorError,
    parse_port_selector,
)


# ---------------------------------------------------------------------------
# Mixed valid syntax
# ---------------------------------------------------------------------------


def test_single_port():
    assert parse_port_selector("80") == (80,)


def test_multiple_individual_ports():
    assert parse_port_selector("80,443,22") == (80, 443, 22)


def test_numeric_range():
    assert parse_port_selector("8000-8010") == tuple(range(8000, 8011))


def test_single_port_range_of_one():
    # start == end is a valid (degenerate) range.
    assert parse_port_selector("8080-8080") == (8080,)


def test_mixed_ports_ranges_and_groups():
    result = parse_port_selector("80,443,8000-8005")
    assert result == (80, 443, 8000, 8001, 8002, 8003, 8004, 8005)


def test_whitespace_around_items_is_tolerated():
    assert parse_port_selector(" 80 , 443 , 8000 - 8002 ") == (80, 443, 8000, 8001, 8002)


# ---------------------------------------------------------------------------
# Group expansion
# ---------------------------------------------------------------------------


def test_group_expansion_web():
    expected = tuple(dict.fromkeys(int(p) for p in PORT_GROUPS["web"]))
    assert parse_port_selector("@web") == expected


def test_group_expansion_combined_with_explicit_ports():
    web_ports = tuple(dict.fromkeys(int(p) for p in PORT_GROUPS["web"]))
    result = parse_port_selector("21,@web")
    assert result[0] == 21
    assert result[1:] == tuple(p for p in web_ports if p != 21)


def test_multiple_groups_expand_and_merge():
    web_ports = [int(p) for p in PORT_GROUPS["web"]]
    db_ports = [int(p) for p in PORT_GROUPS["database"]]
    result = parse_port_selector("@web,@database")
    combined_first_seen = list(dict.fromkeys(web_ports + db_ports))
    assert list(result) == combined_first_seen


# ---------------------------------------------------------------------------
# First-seen deduplication
# ---------------------------------------------------------------------------


def test_duplicate_individual_ports_deduplicated_first_seen_order():
    assert parse_port_selector("443,80,443,80") == (443, 80)


def test_overlapping_ranges_deduplicated():
    assert parse_port_selector("8000-8003,8002-8005") == (8000, 8001, 8002, 8003, 8004, 8005)


def test_group_overlap_with_explicit_port_keeps_first_seen_position():
    web_ports = [int(p) for p in PORT_GROUPS["web"]]
    first_web_port = web_ports[0]
    result = parse_port_selector(f"{first_web_port},@web")
    assert result[0] == first_web_port
    assert result.count(first_web_port) == 1


# ---------------------------------------------------------------------------
# Boundary ports
# ---------------------------------------------------------------------------


def test_minimum_valid_port():
    assert parse_port_selector("1") == (1,)


def test_maximum_valid_port():
    assert parse_port_selector("65535") == (65535,)


def test_port_zero_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("0")


def test_port_above_max_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("65536")


def test_min_max_constants_are_exposed_and_consistent():
    assert MIN_PORT == 1
    assert MAX_PORT == 65535


# ---------------------------------------------------------------------------
# Malformed selectors
# ---------------------------------------------------------------------------


def test_empty_string_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("")


def test_whitespace_only_string_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("   ")


def test_empty_item_between_commas_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("80,,443")


def test_trailing_comma_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("80,443,")


def test_leading_comma_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector(",80,443")


def test_non_numeric_port_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("abc")


def test_non_numeric_port_in_list_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("80,abc,443")


def test_negative_number_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("-80")


def test_plus_signed_number_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("+80")


def test_float_like_port_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("80.5")


def test_non_string_input_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector(80)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Invalid ranges
# ---------------------------------------------------------------------------


def test_reversed_range_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("100-50")


def test_range_missing_end_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("100-")


def test_range_missing_start_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("-100")


def test_range_with_too_many_dashes_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("100-200-300")


def test_range_with_non_numeric_bound_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("abc-100")


def test_range_start_above_max_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("65536-65540")


def test_range_start_zero_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("0-10")


# ---------------------------------------------------------------------------
# Unknown groups
# ---------------------------------------------------------------------------


def test_unknown_group_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("@not-a-real-group")


def test_bare_at_sign_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("@")


def test_group_name_is_case_sensitive_if_not_defined():
    # Only exercised if catalogue's names are lowercase; an uppercase variant
    # of a real group should not silently match.
    with pytest.raises(PortSelectorError):
        parse_port_selector("@WEB".replace("WEB", "WEB"))


# ---------------------------------------------------------------------------
# Range-size limits
# ---------------------------------------------------------------------------


def test_range_at_exact_limit_is_allowed():
    end = MIN_PORT + MAX_RANGE_SIZE - 1
    result = parse_port_selector(f"{MIN_PORT}-{end}")
    assert len(result) == MAX_RANGE_SIZE


def test_range_one_over_limit_is_rejected():
    end = MIN_PORT + MAX_RANGE_SIZE  # one more than the allowed size
    with pytest.raises(PortSelectorError):
        parse_port_selector(f"{MIN_PORT}-{end}")


def test_full_port_space_range_rejected():
    with pytest.raises(PortSelectorError):
        parse_port_selector("1-65535")


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_result_is_deterministic_across_calls():
    selector = "443,80,8000-8003,@web"
    assert parse_port_selector(selector) == parse_port_selector(selector)


def test_result_type_is_tuple_of_ints():
    result = parse_port_selector("80,443")
    assert isinstance(result, tuple)
    assert all(isinstance(p, int) for p in result)
