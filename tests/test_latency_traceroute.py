"""Pruebas del parser de ping (ES/EN, Linux/Windows), traceroute y validación de objetivos."""

from __future__ import annotations

import pytest

from the_other_side.services.latency import parse_ping_output, parse_traceroute_lines, sanitize_target


def test_sanitize_target_blocks_injection() -> None:
    assert sanitize_target("192.168.1.1") == "192.168.1.1"
    assert sanitize_target("switch-core.corp.local") == "switch-core.corp.local"
    with pytest.raises(ValueError):
        sanitize_target("8.8.8.8; rm -rf /")
    with pytest.raises(ValueError):
        sanitize_target("-c 100 1.1.1.1")


def test_parse_ping_linux_and_windows_spanish() -> None:
    linux_out = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.4 ms"
    ok, rtt, ttl, ip = parse_ping_output(linux_out)
    assert ok is True
    assert rtt == 12.4
    assert ttl == 57
    assert ip == "1.1.1.1"

    win_es_out = "Respuesta desde 192.168.1.1: bytes=32 tiempo=2ms TTL=64"
    ok2, rtt2, ttl2, ip2 = parse_ping_output(win_es_out)
    assert ok2 is True
    assert rtt2 == 2.0
    assert ttl2 == 64
    assert ip2 == "192.168.1.1"


def test_parse_traceroute_lines() -> None:
    sample = """
 1  192.168.1.1  1.12 ms  1.05 ms  0.98 ms
 2  * * *
 3  1.1.1.1  11.4 ms  12.0 ms  11.8 ms
"""
    hops = parse_traceroute_lines(sample)
    assert len(hops) == 3
    assert hops[0][0] == 1 and hops[0][1] == "192.168.1.1" and len(hops[0][2]) == 3
    assert hops[1][0] == 2 and hops[1][1] is None and hops[1][2] == []
    assert hops[2][0] == 3 and hops[2][1] == "1.1.1.1"
