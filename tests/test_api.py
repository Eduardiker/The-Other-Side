"""Pruebas de integración de la API FastAPI y la entrega del panel web."""

from __future__ import annotations

from fastapi.testclient import TestClient

from the_other_side.api.app import create_app


def test_api_endpoints_smoke() -> None:
    app = create_app()
    client = TestClient(app)

    # Interfaz web
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "The Other Side" in r_index.text

    # Overview e interfaces
    r_ov = client.get("/api/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert len(ov["interfaces"]) >= 1
    assert ov["oui_builtin_count"] > 100

    # Consulta MAC offline (rápida y determinista)
    r_mac = client.get("/api/mac/lookup", params={"mac": "04:18:D6:AA:BB:CC", "online": "false"})
    assert r_mac.status_code == 200
    assert "Ubiquiti" in r_mac.json()["vendor"]

    # Test de cable sobre la primera interfaz disponible
    first_iface = ov["interfaces"][0]["name"]
    r_cable = client.post("/api/cable-test", json={"interface": first_iface, "run_tdr": False})
    assert r_cable.status_code == 200
    assert r_cable.json()["interface"] == first_iface
    assert len(r_cable.json()["pairs"]) == 4

    # Exportación de informe Markdown
    r_md = client.post(
        "/api/report/markdown",
        json={"hostname": "field-laptop", "os_name": "Linux", "interface": first_iface, "cable": r_cable.json()},
    )
    assert r_md.status_code == 200
    assert "# Informe de Diagnóstico de Red" in r_md.text

    # Auto-Test 1-Clic
    r_auto = client.post("/api/autotest", json={"interface": first_iface, "dns_test_domain": "localhost", "check_public_ip": False})
    assert r_auto.status_code == 200
    assert len(r_auto.json()["steps"]) == 5

    # Wake-on-LAN (validación de MAC)
    r_wol = client.post("/api/tools/wol", json={"mac": "invalid-mac"})
    assert r_wol.status_code == 200
    assert r_wol.json()["success"] is False

    # Comprobación DNS local
    r_dns = client.post("/api/dns/check", json={"hostname": "localhost", "servers": ["system"]})
    assert r_dns.status_code == 200
    assert len(r_dns.json()["probes"]) == 1

