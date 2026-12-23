"""Esquemas de datos Pydantic para todos los módulos de diagnóstico."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


class MacLookupResult(BaseModel):
    query: str
    mac: str
    oui_prefix: str
    vendor: str
    source: Literal["special", "cache", "builtin", "online", "unknown"]
    is_valid: bool = True
    is_multicast: bool = False
    is_locally_administered: bool = False
    device_hint: str | None = None
    notes: list[str] = Field(default_factory=list)


class NicInfo(BaseModel):
    name: str
    is_up: bool
    speed_mbps: int
    duplex: Literal["full", "half", "unknown"]
    mtu: int
    mac: str | None = None
    vendor: str | None = None
    ipv4: list[str] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    netmask: str | None = None
    gateway: str | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    rx_errors: int = 0
    tx_errors: int = 0
    rx_drops: int = 0
    tx_drops: int = 0
    is_loopback: bool = False
    is_virtual_guess: bool = False
    is_wireless: bool = False
    health: Literal["ok", "warning", "critical", "down"] = "ok"
    hints: list[str] = Field(default_factory=list)


class CablePairResult(BaseModel):
    pair: str  # "A (1-2)", "B (3-6)", "C (4-5)", "D (7-8)"
    pins: str
    status: Literal[
        "ok",
        "open",
        "short_same_pair",
        "short_cross_pair",
        "abnormal",
        "unknown",
    ] = "unknown"
    status_label: str = "Desconocido"
    fault_length_m: float | None = None


class CableDiagnosticResult(BaseModel):
    interface: str
    os_name: str
    link_detected: bool
    speed_mbps: int
    duplex: Literal["full", "half", "unknown"]
    auto_negotiation: str | None = None
    supported_max_speed_mbps: int | None = None
    tdr_supported: bool = False
    tdr_source: str = "heuristic"
    tdr_message: str = ""
    overall_status: Literal["ok", "degraded", "fault", "disconnected", "unknown"] = "unknown"
    pairs: list[CablePairResult] = Field(default_factory=list)
    rx_errors: int = 0
    tx_errors: int = 0
    rx_drops: int = 0
    tx_drops: int = 0
    driver_stats: dict[str, int] = Field(default_factory=dict)
    findings: list[str] = Field(default_factory=list)
    raw_output: str | None = None


class LinkNeighbor(BaseModel):
    protocol: Literal["LLDP", "CDP"]
    interface: str
    source_mac: str
    source_vendor: str | None = None
    chassis_id: str | None = None
    system_name: str | None = None
    system_description: str | None = None
    platform: str | None = None
    port_id: str | None = None
    port_description: str | None = None
    management_ips: list[str] = Field(default_factory=list)
    vlan_id: int | None = None
    vlan_name: str | None = None
    voice_vlan_id: int | None = None
    capabilities: list[str] = Field(default_factory=list)
    duplex: str | None = None
    poe_info: str | None = None
    ttl: int | None = None
    captured_at: str


class NeighborDiscoveryResponse(BaseModel):
    interface: str
    duration_sec: float
    neighbors: list[LinkNeighbor] = Field(default_factory=list)
    capture_method: str = "scapy"
    warnings: list[str] = Field(default_factory=list)


class ArpEntry(BaseModel):
    ip: str
    mac: str
    vendor: str
    vendor_source: str = "unknown"
    interface: str | None = None
    state: str | None = None
    hostname: str | None = None
    is_gateway: bool = False
    is_locally_administered: bool = False


class ArpScanResponse(BaseModel):
    interface: str | None = None
    subnet: str | None = None
    method: str = "os_table"
    entries: list[ArpEntry] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class PingSample(BaseModel):
    seq: int
    target: str
    resolved_ip: str | None = None
    success: bool
    rtt_ms: float | None = None
    ttl: int | None = None
    timestamp: float
    sent: int
    received: int
    loss_pct: float
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None
    error: str | None = None


class TracerouteHop(BaseModel):
    hop: int
    ip: str | None = None
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    sent: int = 0
    received: int = 0
    loss_pct: float = 0.0
    last_ms: float | None = None
    avg_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None
    is_timeout: bool = False


class TracerouteResponse(BaseModel):
    target: str
    resolved_ip: str | None = None
    total_hops: int = 0
    reached: bool = False
    hops: list[TracerouteHop] = Field(default_factory=list)
    method: str = "system"
    warnings: list[str] = Field(default_factory=list)


class SnmpTraceRequest(BaseModel):
    seed_switch_ip: str = Field(..., description="IP de gestión del primer switch (ej. obtenido por LLDP/CDP)")
    target: str = Field(..., description="Dirección MAC o IP del equipo a localizar")
    community: str = Field(default="public", description="Comunidad SNMPv2c")
    port: int = Field(default=161, ge=1, le=65535)
    max_hops: int = Field(default=10, ge=1, le=25)
    timeout_sec: float = Field(default=2.0, ge=0.3, le=10.0)


class SnmpSwitchHop(BaseModel):
    hop_index: int
    switch_ip: str
    sys_name: str | None = None
    sys_descr: str | None = None
    egress_if_index: int | None = None
    egress_port: str | None = None
    egress_speed_mbps: int | None = None
    egress_oper_status: str | None = None
    egress_in_errors: int | None = None
    egress_out_errors: int | None = None
    vlan_id: int | None = None
    next_hop_type: Literal["switch", "endpoint", "unknown", "loop", "error"] = "unknown"
    next_device_name: str | None = None
    next_device_ip: str | None = None
    next_device_port: str | None = None
    discovery_protocol: Literal["LLDP", "CDP", "FDB", "NONE"] = "NONE"
    notes: list[str] = Field(default_factory=list)


class SnmpTraceResponse(BaseModel):
    target_input: str
    target_mac: str | None = None
    target_vendor: str | None = None
    seed_switch_ip: str
    total_switch_hops: int = 0
    reached_endpoint_port: bool = False
    endpoint_switch: str | None = None
    endpoint_port: str | None = None
    hops: list[SnmpSwitchHop] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class SystemOverview(BaseModel):
    app_version: str
    hostname: str
    os_name: str
    os_release: str
    is_admin: bool
    capabilities: dict[str, bool]
    oui_cache_count: int
    oui_builtin_count: int
    interfaces: list[NicInfo] = Field(default_factory=list)


class AutoTestStep(BaseModel):
    id: str
    name: str
    status: Literal["pass", "warn", "fail", "skip"]
    summary: str
    latency_ms: float | None = None
    details: dict[str, str] = Field(default_factory=dict)


class AutoTestResponse(BaseModel):
    interface: str
    overall_status: Literal["pass", "warn", "fail"]
    duration_ms: float
    ipv4: str | None = None
    gateway_ip: str | None = None
    gateway_mac: str | None = None
    gateway_vendor: str | None = None
    dhcp_server: str | None = None
    dns_servers: list[str] = Field(default_factory=list)
    public_ip: str | None = None
    steps: list[AutoTestStep] = Field(default_factory=list)


class OpenPortInfo(BaseModel):
    port: int
    service: str
    rtt_ms: float
    banner: str | None = None
    http_title: str | None = None
    tls_subject: str | None = None
    tls_issuer: str | None = None
    tls_not_after: str | None = None


class PortScanRequest(BaseModel):
    target: str
    profile: Literal["infra", "common", "custom"] = "infra"
    custom_ports: str | None = None
    timeout_sec: float = Field(default=0.8, ge=0.2, le=5.0)
    grab_banners: bool = True


class PortScanResponse(BaseModel):
    target: str
    resolved_ip: str | None = None
    hostname: str | None = None
    scanned_count: int = 0
    duration_ms: float = 0.0
    open_ports: list[OpenPortInfo] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class DnsCheckRequest(BaseModel):
    hostname: str = "cloudflare.com"
    servers: list[str] = Field(default_factory=lambda: ["system", "1.1.1.1", "8.8.8.8"])


class DnsServerProbe(BaseModel):
    server: str
    success: bool
    latency_ms: float | None = None
    records: list[str] = Field(default_factory=list)
    error: str | None = None


class DnsCheckResponse(BaseModel):
    hostname: str
    probes: list[DnsServerProbe] = Field(default_factory=list)


class WolRequest(BaseModel):
    mac: str
    broadcast_ip: str = "255.255.255.255"
    port: int = Field(default=9, ge=1, le=65535)


class WolResponse(BaseModel):
    success: bool
    mac: str
    broadcast_ip: str
    port: int
    message: str


class SnmpPortsRequest(BaseModel):
    switch_ip: str
    community: str = "public"
    port: int = Field(default=161, ge=1, le=65535)
    timeout_sec: float = Field(default=2.0, ge=0.3, le=10.0)


class SnmpSwitchPortInfo(BaseModel):
    if_index: int
    name: str
    alias: str | None = None
    admin_status: str | None = None
    oper_status: str | None = None
    speed_mbps: int | None = None
    in_errors: int = 0
    out_errors: int = 0
    neighbor_name: str | None = None
    neighbor_port: str | None = None
    neighbor_protocol: str | None = None


class SnmpPortsResponse(BaseModel):
    switch_ip: str
    sys_name: str | None = None
    sys_descr: str | None = None
    total_ports: int = 0
    up_ports: int = 0
    error_ports: int = 0
    ports: list[SnmpSwitchPortInfo] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

