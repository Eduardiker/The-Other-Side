"""Servidor FastAPI para The Other Side: endpoints REST, WebSocket de latencia y panel web."""

from __future__ import annotations

import asyncio
import platform
import shutil
import socket
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from the_other_side import __version__
from the_other_side.config import WEB_DIR
from the_other_side.models import (
    ArpScanResponse,
    AutoTestResponse,
    CableDiagnosticResult,
    DnsCheckRequest,
    DnsCheckResponse,
    MacLookupResult,
    NeighborDiscoveryResponse,
    NicInfo,
    PortScanRequest,
    PortScanResponse,
    SnmpPortsRequest,
    SnmpPortsResponse,
    SnmpTraceRequest,
    SnmpTraceResponse,
    SystemOverview,
    TracerouteResponse,
    WolRequest,
    WolResponse,
)
from the_other_side.services.autotest import run_port_autotest
from the_other_side.services.discovery import listen_lldp_cdp, scan_arp_neighbors
from the_other_side.services.interfaces import is_admin_user, list_interfaces, run_cable_diagnostics
from the_other_side.services.latency import run_traceroute, sanitize_target, stream_ping
from the_other_side.services.mac_oui import mac_oui_service
from the_other_side.services.port_tools import run_dns_check, scan_tcp_ports, send_wake_on_lan
from the_other_side.services.reporting import build_markdown_report
from the_other_side.services.snmp_l2 import inspect_switch_ports, trace_l2_switches


class CableTestRequest(BaseModel):
    interface: str
    run_tdr: bool = True


class AutoTestRequest(BaseModel):
    interface: str
    dns_test_domain: str = "cloudflare.com"
    check_public_ip: bool = True


class NeighborListenRequest(BaseModel):
    interface: str
    duration_sec: float = Field(default=15.0, ge=2.0, le=65.0)


class MacBatchRequest(BaseModel):
    macs: list[str] = Field(..., max_length=200)
    online: bool = True


class TracerouteRequest(BaseModel):
    target: str
    max_hops: int = Field(default=20, ge=1, le=30)
    probes_per_hop: int = Field(default=3, ge=1, le=5)
    resolve_names: bool = True


def _detect_capabilities() -> dict[str, bool]:
    scapy_available = False
    try:
        import scapy  # noqa: F401

        scapy_available = True
    except Exception:
        scapy_available = False

    return {
        "scapy": scapy_available,
        "ethtool": bool(shutil.which("ethtool")),
        "lldpctl": bool(shutil.which("lldpctl")),
        "ping": bool(shutil.which("ping")),
        "traceroute": bool(shutil.which("traceroute") or shutil.which("tracert")),
        "powershell": bool(shutil.which("powershell") or shutil.which("pwsh")),
        "snmp_v2c": True,
    }


def create_app() -> FastAPI:
    app = FastAPI(
        title="The Other Side",
        version=__version__,
        description="Panel de diagnóstico de red en campo para técnicos de infraestructuras.",
    )

    @app.get("/api/overview", response_model=SystemOverview)
    async def api_overview() -> SystemOverview:
        oui_stats = mac_oui_service.stats()
        return SystemOverview(
            app_version=__version__,
            hostname=socket.gethostname(),
            os_name=platform.system(),
            os_release=platform.release(),
            is_admin=is_admin_user(),
            capabilities=_detect_capabilities(),
            oui_cache_count=oui_stats["cached_count"],
            oui_builtin_count=oui_stats["builtin_count"],
            interfaces=list_interfaces(),
        )

    @app.get("/api/interfaces", response_model=list[NicInfo])
    async def api_interfaces() -> list[NicInfo]:
        return list_interfaces()

    @app.post("/api/cable-test", response_model=CableDiagnosticResult)
    async def api_cable_test(req: CableTestRequest) -> CableDiagnosticResult:
        return await run_cable_diagnostics(req.interface, run_tdr=req.run_tdr)

    @app.get("/api/mac/lookup", response_model=MacLookupResult)
    async def api_mac_lookup(
        mac: str = Query(..., min_length=6, description="Dirección MAC o prefijo OUI"),
        online: bool = Query(default=True, description="Consultar API online si no está en caché local"),
    ) -> MacLookupResult:
        return await mac_oui_service.lookup(mac, allow_online=online)

    @app.post("/api/mac/batch", response_model=list[MacLookupResult])
    async def api_mac_batch(req: MacBatchRequest) -> list[MacLookupResult]:
        return await mac_oui_service.lookup_many(req.macs, allow_online=req.online)

    @app.post("/api/mac/sync-ieee")
    async def api_mac_sync_ieee() -> dict[str, Any]:
        try:
            return await mac_oui_service.sync_ieee_oui_database()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"No se pudo descargar la base IEEE OUI: {exc}") from exc

    @app.post("/api/neighbors/listen", response_model=NeighborDiscoveryResponse)
    async def api_neighbors_listen(req: NeighborListenRequest) -> NeighborDiscoveryResponse:
        return await listen_lldp_cdp(req.interface, duration_sec=req.duration_sec)

    @app.get("/api/arp", response_model=ArpScanResponse)
    async def api_arp_scan(
        interface: str | None = Query(default=None),
        active: bool = Query(default=False),
        online: bool = Query(default=True),
    ) -> ArpScanResponse:
        return await scan_arp_neighbors(interface=interface, active_scan=active, allow_online_oui=online)

    @app.post("/api/traceroute", response_model=TracerouteResponse)
    async def api_traceroute(req: TracerouteRequest) -> TracerouteResponse:
        try:
            sanitize_target(req.target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return await run_traceroute(
            target=req.target,
            max_hops=req.max_hops,
            probes_per_hop=req.probes_per_hop,
            resolve_names=req.resolve_names,
        )

    @app.post("/api/autotest", response_model=AutoTestResponse)
    async def api_autotest(req: AutoTestRequest) -> AutoTestResponse:
        try:
            sanitize_target(req.dns_test_domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return await run_port_autotest(
            interface=req.interface,
            dns_test_domain=req.dns_test_domain,
            check_public_ip=req.check_public_ip,
        )

    @app.post("/api/ports/scan", response_model=PortScanResponse)
    async def api_ports_scan(req: PortScanRequest) -> PortScanResponse:
        try:
            sanitize_target(req.target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return await scan_tcp_ports(req)

    @app.post("/api/dns/check", response_model=DnsCheckResponse)
    async def api_dns_check(req: DnsCheckRequest) -> DnsCheckResponse:
        try:
            sanitize_target(req.hostname)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return await run_dns_check(req)

    @app.post("/api/tools/wol", response_model=WolResponse)
    async def api_tools_wol(req: WolRequest) -> WolResponse:
        return send_wake_on_lan(req)

    @app.post("/api/snmp/trace", response_model=SnmpTraceResponse)
    async def api_snmp_trace(req: SnmpTraceRequest) -> SnmpTraceResponse:
        return await trace_l2_switches(req)

    @app.post("/api/snmp/ports", response_model=SnmpPortsResponse)
    async def api_snmp_ports(req: SnmpPortsRequest) -> SnmpPortsResponse:
        return await inspect_switch_ports(req)

    @app.post("/api/report/markdown", response_class=PlainTextResponse)
    async def api_report_markdown(payload: dict[str, Any]) -> PlainTextResponse:
        md = build_markdown_report(payload)
        return PlainTextResponse(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="the-other-side-report.md"'},
        )

    @app.websocket("/ws/ping")
    async def ws_ping(
        websocket: WebSocket,
        target: str = Query(default="1.1.1.1"),
        interval: float = Query(default=1.0, ge=0.25, le=10.0),
    ) -> None:
        await websocket.accept()
        try:
            clean_target = sanitize_target(target)
        except ValueError as exc:
            await websocket.send_json({"error": str(exc)})
            await websocket.close(code=1008)
            return

        async def _listen_disconnect() -> None:
            try:
                while True:
                    await websocket.receive_text()
            except WebSocketDisconnect:
                pass

        disconnect_task = asyncio.create_task(_listen_disconnect())
        try:
            async for sample in stream_ping(clean_target, interval_sec=interval, max_count=0):
                if disconnect_task.done():
                    break
                await websocket.send_json(sample.model_dump())
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            try:
                await websocket.send_json({"error": str(exc)})
            except Exception:
                pass
        finally:
            disconnect_task.cancel()

    # Montar archivos estáticos de la interfaz web
    if WEB_DIR.exists():
        app.mount("/css", StaticFiles(directory=str(WEB_DIR / "css")), name="css")
        app.mount("/js", StaticFiles(directory=str(WEB_DIR / "js")), name="js")

    @app.get("/", include_in_schema=False)
    async def index_page() -> FileResponse:
        index_file = WEB_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="Interfaz web no encontrada.")
        return FileResponse(str(index_file))

    return app


app = create_app()
