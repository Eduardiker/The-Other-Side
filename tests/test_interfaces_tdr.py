"""Pruebas del parser de diagnóstico físico de cable TDR y ethtool."""

from __future__ import annotations

from the_other_side.services.interfaces import parse_ethtool_cable_test, parse_ethtool_link_info


SAMPLE_TDR_CUT = """
Cable test started for device eth0.
Cable test completed for device eth0.
Pair A code OK
Pair B code OK
Pair C code Open Circuit
Pair C, fault length: 14.20m
Pair D code Same-pair Short
Pair D, fault length: 14.50m
"""

SAMPLE_ETHTOOL_INFO = """
Settings for eth0:
	Supported ports: [ TP ]
	Supported link modes:   10baseT/Half 10baseT/Full
	                        100baseT/Half 100baseT/Full
	                        1000baseT/Full
	Auto-negotiation: on
	Speed: 100Mb/s
	Duplex: Full
	Link detected: yes
"""


def test_parse_ethtool_cable_test_detects_open_and_short() -> None:
    pairs = parse_ethtool_cable_test(SAMPLE_TDR_CUT)
    assert len(pairs) == 4
    by_pins = {p.pins: p for p in pairs}

    assert by_pins["1-2"].status == "ok"
    assert by_pins["3-6"].status == "ok"
    assert by_pins["4-5"].status == "open"
    assert by_pins["4-5"].fault_length_m == 14.2
    assert by_pins["7-8"].status == "short_same_pair"
    assert by_pins["7-8"].fault_length_m == 14.5


def test_parse_ethtool_link_info() -> None:
    info = parse_ethtool_link_info(SAMPLE_ETHTOOL_INFO)
    assert info["auto_neg"] == "on"
    assert info["link_detected"] is True
    assert info["supported_max_speed"] == 1000
