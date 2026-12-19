"""Pruebas del servicio de normalización y resolución MAC/OUI."""

from __future__ import annotations

from pathlib import Path

import pytest

from the_other_side.services.mac_oui import MacOuiService, normalize_mac


def test_normalize_mac_formats() -> None:
    assert normalize_mac("00:1a:1e:44:21:0a") == ("00:1A:1E:44:21:0A", "00:1A:1E")
    assert normalize_mac("00-1A-1E-44-21-0A") == ("00:1A:1E:44:21:0A", "00:1A:1E")
    assert normalize_mac("001a.1e44.210a") == ("00:1A:1E:44:21:0A", "00:1A:1E")
    assert normalize_mac("001a1e44210a") == ("00:1A:1E:44:21:0A", "00:1A:1E")
    assert normalize_mac("00:1A:1E") == ("00:1A:1E:00:00:00", "00:1A:1E")
    assert normalize_mac("invalid-mac") == (None, None)


def test_lookup_builtin_special_and_laa(tmp_path: Path) -> None:
    svc = MacOuiService(db_path=tmp_path / "test_oui.db")

    aruba = svc.lookup_sync_offline("00:1A:1E:11:22:33")
    assert aruba.is_valid
    assert aruba.source == "builtin"
    assert "Aruba" in aruba.vendor
    assert aruba.device_hint is not None

    lldp = svc.lookup_sync_offline("01:80:C2:00:00:0E")
    assert lldp.source == "special"
    assert lldp.is_multicast
    assert "LLDP" in lldp.vendor

    vrrp = svc.lookup_sync_offline("00:00:5E:00:01:0A")
    assert vrrp.source == "special"
    assert "VRID 10" in vrrp.vendor

    # Bit LAA (0x02) activo en el primer octeto: 02:xx:xx...
    laa = svc.lookup_sync_offline("02:AA:BB:CC:DD:EE")
    assert laa.is_locally_administered
    assert not laa.is_multicast


@pytest.mark.asyncio
async def test_cache_persistence(tmp_path: Path) -> None:
    db = tmp_path / "cache.db"
    svc = MacOuiService(db_path=db)
    svc._save_cache("AA:BB:CC", "Laboratorio Infraestructuras S.L.", "online")

    res = await svc.lookup("aa-bb-cc-11-22-33", allow_online=False)
    assert res.source == "cache"
    assert res.vendor == "Laboratorio Infraestructuras S.L."
