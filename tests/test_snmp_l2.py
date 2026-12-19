"""Pruebas end-to-end del cliente SNMPv2c ASN.1/BER y del trazador L2 con un switch UDP simulado."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from the_other_side.models import SnmpTraceRequest
from the_other_side.services.snmp_l2 import (
    OID_DOT1D_BASE_PORT_IFINDEX,
    OID_DOT1Q_TP_FDB_PORT,
    OID_IF_HIGH_SPEED,
    OID_IF_IN_ERRORS,
    OID_IF_NAME,
    OID_IF_OPER_STATUS,
    OID_IF_OUT_ERRORS,
    OID_LLDP_LOC_PORT_ID,
    OID_LLDP_REM_MAN_ADDR_IFID,
    OID_LLDP_REM_PORT_ID,
    OID_LLDP_REM_SYS_CAP_ENABLED,
    OID_LLDP_REM_SYS_NAME,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    PDU_GET_NEXT_REQUEST,
    PDU_GET_REQUEST,
    PDU_GET_RESPONSE,
    TAG_INTEGER,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    decode_oid,
    decode_tlv,
    encode_int,
    encode_octet_string,
    encode_snmp_packet,
    encode_tlv,
    trace_l2_switches,
)


def _oid_key(oid: str) -> tuple[int, ...]:
    return tuple(int(x) for x in oid.split("."))


def _encode_value(val: Any) -> bytes:
    if isinstance(val, int):
        return encode_int(val, TAG_INTEGER)
    if isinstance(val, (bytes, str)):
        return encode_octet_string(val)
    return encode_tlv(0x05, b"")


class _MockSnmpAgent(asyncio.DatagramProtocol):
    """Agente SNMPv2c real por UDP para validar GET/GETNEXT sobre la red loopback."""

    def __init__(self, mib: dict[str, Any], community: str = "public") -> None:
        self.mib = mib
        self.sorted_oids = sorted(mib.keys(), key=_oid_key)
        self.community = community
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        _, msg_body, _ = decode_tlv(data, 0)
        _, _, pos = decode_tlv(msg_body, 0)  # version
        _, comm_raw, pos = decode_tlv(msg_body, pos)
        if comm_raw.decode("utf-8", errors="ignore") != self.community:
            return
        pdu_tag, pdu_body, _ = decode_tlv(msg_body, pos)
        _, req_raw, p = decode_tlv(pdu_body, 0)
        req_id = int.from_bytes(req_raw, "big", signed=True)
        _, _, p = decode_tlv(pdu_body, p)
        _, _, p = decode_tlv(pdu_body, p)
        _, vblist_raw, _ = decode_tlv(pdu_body, p)

        resp_vbs: list[tuple[str, bytes]] = []
        vp = 0
        while vp < len(vblist_raw):
            _, vb_raw, vp = decode_tlv(vblist_raw, vp)
            _, oid_raw, _ = decode_tlv(vb_raw, 0)
            req_oid = decode_oid(oid_raw)

            if pdu_tag == PDU_GET_REQUEST:
                if req_oid in self.mib:
                    resp_vbs.append((req_oid, _encode_value(self.mib[req_oid])))
                else:
                    resp_vbs.append((req_oid, encode_tlv(0x80, b"")))
            elif pdu_tag == PDU_GET_NEXT_REQUEST:
                req_k = _oid_key(req_oid)
                nxt = next((o for o in self.sorted_oids if _oid_key(o) > req_k), None)
                if nxt is None:
                    resp_vbs.append((req_oid, encode_tlv(0x82, b"")))
                else:
                    resp_vbs.append((nxt, _encode_value(self.mib[nxt])))

        pkt = encode_snmp_packet(self.community, PDU_GET_RESPONSE, req_id, resp_vbs)
        if self.transport:
            self.transport.sendto(pkt, addr)


@pytest.mark.asyncio
async def test_snmp_l2_trace_locates_endpoint_port_and_errors() -> None:
    target_mac = "00:40:8C:10:20:30"  # Axis camera
    mac_dec = "0.64.140.16.32.48"

    # Switch 1 (127.0.0.1) tiene la MAC en puerto Gi1/0/48 -> LLDP apunta a 127.0.0.2
    mib_sw1 = {
        OID_SYS_NAME: "SW-CORE-01",
        OID_SYS_DESCR: "Cisco Catalyst 9300",
        f"{OID_IF_NAME}.48": "Gi1/0/48",
        f"{OID_IF_OPER_STATUS}.48": 1,
        f"{OID_IF_HIGH_SPEED}.48": 10000,
        f"{OID_IF_IN_ERRORS}.48": 0,
        f"{OID_IF_OUT_ERRORS}.48": 0,
        f"{OID_DOT1D_BASE_PORT_IFINDEX}.48": 48,
        f"{OID_DOT1Q_TP_FDB_PORT}.20.{mac_dec}": 48,
        f"{OID_LLDP_LOC_PORT_ID}.48": "Gi1/0/48",
        f"{OID_LLDP_REM_SYS_NAME}.0.48.1": "SW-PLANTA2-04",
        f"{OID_LLDP_REM_PORT_ID}.0.48.1": "Gi1/0/49",
        f"{OID_LLDP_REM_SYS_CAP_ENABLED}.0.48.1": b"\x20\x00",
        f"{OID_LLDP_REM_MAN_ADDR_IFID}.0.48.1.1.4.127.0.0.2": 1,
    }

    # Switch 2 (127.0.0.2) tiene la MAC en puerto de acceso Gi1/0/14 con 3 errores RX y sin switch vecino
    mib_sw2 = {
        OID_SYS_NAME: "SW-PLANTA2-04",
        OID_SYS_DESCR: "Aruba 2930F",
        f"{OID_IF_NAME}.14": "Gi1/0/14",
        f"{OID_IF_OPER_STATUS}.14": 1,
        f"{OID_IF_HIGH_SPEED}.14": 1000,
        f"{OID_IF_IN_ERRORS}.14": 3,
        f"{OID_IF_OUT_ERRORS}.14": 0,
        f"{OID_DOT1D_BASE_PORT_IFINDEX}.14": 14,
        f"{OID_DOT1Q_TP_FDB_PORT}.20.{mac_dec}": 14,
    }

    loop = asyncio.get_running_loop()
    t1, _ = await loop.create_datagram_endpoint(lambda: _MockSnmpAgent(mib_sw1), local_addr=("127.0.0.1", 0))
    port = t1.get_extra_info("sockname")[1]
    t2, _ = await loop.create_datagram_endpoint(lambda: _MockSnmpAgent(mib_sw2), local_addr=("127.0.0.2", port))

    try:
        res = await trace_l2_switches(
            SnmpTraceRequest(
                seed_switch_ip="127.0.0.1",
                target=target_mac,
                community="public",
                port=port,
                max_hops=5,
                timeout_sec=1.5,
            )
        )
    finally:
        t1.close()
        t2.close()

    assert res.reached_endpoint_port is True
    assert res.total_switch_hops == 2
    assert res.endpoint_switch == "SW-PLANTA2-04"
    assert res.endpoint_port == "Gi1/0/14"
    assert "Axis" in (res.target_vendor or "")

    assert res.hops[0].sys_name == "SW-CORE-01"
    assert res.hops[0].next_hop_type == "switch"
    assert res.hops[0].next_device_ip == "127.0.0.2"
    assert res.hops[0].egress_speed_mbps == 10000
    assert res.hops[0].vlan_id == 20

    assert res.hops[1].sys_name == "SW-PLANTA2-04"
    assert res.hops[1].next_hop_type == "endpoint"
    assert res.hops[1].egress_in_errors == 3


@pytest.mark.asyncio
async def test_snmp_inspect_switch_ports() -> None:
    from the_other_side.models import SnmpPortsRequest
    from the_other_side.services.snmp_l2 import (
        OID_IF_ADMIN_STATUS,
        OID_IF_ALIAS,
        inspect_switch_ports,
    )

    mib = {
        OID_SYS_NAME: "SW-RACK-02",
        OID_SYS_DESCR: "HPE Aruba 2930M",
        f"{OID_IF_NAME}.1": "1/1",
        f"{OID_IF_ALIAS}.1": "Camara Entrada Principal",
        f"{OID_IF_ADMIN_STATUS}.1": 1,
        f"{OID_IF_OPER_STATUS}.1": 1,
        f"{OID_IF_HIGH_SPEED}.1": 1000,
        f"{OID_IF_IN_ERRORS}.1": 12,
        f"{OID_IF_OUT_ERRORS}.1": 0,
        f"{OID_IF_NAME}.48": "1/48",
        f"{OID_IF_ALIAS}.48": "Uplink Core Fibra",
        f"{OID_IF_ADMIN_STATUS}.48": 1,
        f"{OID_IF_OPER_STATUS}.48": 1,
        f"{OID_IF_HIGH_SPEED}.48": 10000,
        f"{OID_IF_IN_ERRORS}.48": 0,
        f"{OID_IF_OUT_ERRORS}.48": 0,
        f"{OID_LLDP_LOC_PORT_ID}.48": "1/48",
        f"{OID_LLDP_REM_SYS_NAME}.0.48.1": "SW-CORE-01",
        f"{OID_LLDP_REM_PORT_ID}.0.48.1": "Ten1/1/1",
    }

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: _MockSnmpAgent(mib), local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    try:
        res = await inspect_switch_ports(
            SnmpPortsRequest(switch_ip="127.0.0.1", community="public", port=port, timeout_sec=1.5)
        )
    finally:
        transport.close()

    assert res.sys_name == "SW-RACK-02"
    assert res.total_ports == 2
    assert res.up_ports == 2
    assert res.error_ports == 1

    by_name = {p.name: p for p in res.ports}
    assert by_name["1/1"].alias == "Camara Entrada Principal"
    assert by_name["1/1"].in_errors == 12
    assert by_name["1/48"].neighbor_name == "SW-CORE-01"
    assert by_name["1/48"].neighbor_port == "Ten1/1/1"
    assert by_name["1/48"].neighbor_protocol == "LLDP"

