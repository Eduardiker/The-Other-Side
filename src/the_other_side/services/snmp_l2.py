"""Cliente SNMPv2c puro en Python (ASN.1/BER) y trazador de saltos L2 entre switches."""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import struct
from typing import Any

from the_other_side.models import (
    SnmpPortsRequest,
    SnmpPortsResponse,
    SnmpSwitchHop,
    SnmpSwitchPortInfo,
    SnmpTraceRequest,
    SnmpTraceResponse,
)
from the_other_side.services.discovery import _read_os_arp_table
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac

# Etiquetas ASN.1 / BER SNMP
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46

PDU_GET_REQUEST = 0xA0
PDU_GET_NEXT_REQUEST = 0xA1
PDU_GET_RESPONSE = 0xA2
PDU_GET_BULK_REQUEST = 0xA5

END_OF_MIB_TAGS = {0x80, 0x81, 0x82}

# OIDs estándar para topología L2 y diagnóstico de puertos
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

# ARP MIB en switch (para resolver IP -> MAC si el usuario introdujo una IP)
OID_IP_NET_TO_MEDIA_PHYS = "1.3.6.1.2.1.4.22.1.2"

# BRIDGE-MIB y Q-BRIDGE-MIB (tablas de direcciones MAC -> puerto)
OID_DOT1D_BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
OID_DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
OID_DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"

# LLDP-MIB (IEEE 802.1AB)
OID_LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
OID_LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
OID_LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
OID_LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
OID_LLDP_REM_SYS_CAP_ENABLED = "1.0.8802.1.1.2.1.4.1.1.12"
OID_LLDP_REM_MAN_ADDR_IFID = "1.0.8802.1.1.2.1.4.2.1.4"

# CISCO-CDP-MIB
OID_CDP_CACHE_ADDRESS = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
OID_CDP_CACHE_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
OID_CDP_CACHE_DEVICE_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
OID_CDP_CACHE_CAPABILITIES = "1.3.6.1.4.1.9.9.23.1.2.1.1.9"

IF_OPER_STATUS_MAP = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}


# ---------------------------------------------------------------------------
# Codificador / Decodificador ASN.1 BER minimalista para SNMPv2c
# ---------------------------------------------------------------------------

def _encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    chunks = []
    while n > 0:
        chunks.append(n & 0xFF)
        n >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks)]) + bytes(chunks)


def encode_tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(payload)) + payload


def encode_int(value: int, tag: int = TAG_INTEGER) -> bytes:
    if value == 0:
        return encode_tlv(tag, b"\x00")
    # Entero con signo en complemento a 2
    num_bytes = (value.bit_length() + 8) // 8
    raw = value.to_bytes(num_bytes, byteorder="big", signed=True)
    # Eliminar bytes redundantes de signo
    while len(raw) > 1 and (
        (raw[0] == 0x00 and not (raw[1] & 0x80)) or (raw[0] == 0xFF and (raw[1] & 0x80))
    ):
        raw = raw[1:]
    return encode_tlv(tag, raw)


def encode_octet_string(value: bytes | str) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return encode_tlv(TAG_OCTET_STRING, raw)


def encode_oid(oid_str: str) -> bytes:
    parts = [int(p) for p in oid_str.strip(".").split(".") if p]
    if len(parts) < 2:
        raise ValueError(f"OID inválido: {oid_str}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for sub in parts[2:]:
        if sub < 0x80:
            out.append(sub)
        else:
            enc = []
            while sub > 0:
                enc.append(sub & 0x7F)
                sub >>= 7
            enc.reverse()
            for i, b in enumerate(enc):
                out.append(b | (0x80 if i < len(enc) - 1 else 0))
    return encode_tlv(TAG_OID, bytes(out))


def encode_snmp_packet(
    community: str,
    pdu_type: int,
    request_id: int,
    varbinds: list[tuple[str, bytes]],
    version: int = 1,  # 0=v1, 1=v2c
    error_status: int = 0,
    error_index: int = 0,
) -> bytes:
    vb_bytes = b"".join(
        encode_tlv(TAG_SEQUENCE, encode_oid(oid) + val_tlv)
        for oid, val_tlv in varbinds
    )
    pdu_body = (
        encode_int(request_id)
        + encode_int(error_status)
        + encode_int(error_index)
        + encode_tlv(TAG_SEQUENCE, vb_bytes)
    )
    msg_body = (
        encode_int(version)
        + encode_octet_string(community)
        + encode_tlv(pdu_type, pdu_body)
    )
    return encode_tlv(TAG_SEQUENCE, msg_body)


def _decode_length(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    offset += 1
    if not (first & 0x80):
        return first, offset
    num_octets = first & 0x7F
    length = int.from_bytes(data[offset : offset + num_octets], "big")
    return length, offset + num_octets


def decode_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    tag = data[offset]
    length, pos = _decode_length(data, offset + 1)
    value = data[pos : pos + length]
    return tag, value, pos + length


def decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def decode_value(tag: int, raw: bytes) -> Any:
    if tag == TAG_INTEGER:
        return int.from_bytes(raw, "big", signed=True) if raw else 0
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return int.from_bytes(raw, "big", signed=False) if raw else 0
    if tag == TAG_IPADDRESS and len(raw) == 4:
        return socket.inet_ntoa(raw)
    if tag == TAG_OID:
        return decode_oid(raw)
    if tag == TAG_OCTET_STRING:
        return raw
    if tag == TAG_NULL or tag in END_OF_MIB_TAGS:
        return None
    return raw


def decode_snmp_response(packet: bytes) -> tuple[int, int, list[tuple[str, int, Any]]]:
    """Devuelve (request_id, error_status, [(oid, tag, value), ...])."""
    tag, msg_body, _ = decode_tlv(packet, 0)
    if tag != TAG_SEQUENCE:
        raise ValueError("Paquete SNMP inválido (no comienza por SEQUENCE).")

    _, _, pos = decode_tlv(msg_body, 0)  # version
    _, _, pos = decode_tlv(msg_body, pos)  # community
    pdu_tag, pdu_body, _ = decode_tlv(msg_body, pos)
    if pdu_tag != PDU_GET_RESPONSE:
        raise ValueError(f"PDU SNMP inesperada: 0x{pdu_tag:02x}")

    _, req_raw, p = decode_tlv(pdu_body, 0)
    _, err_raw, p = decode_tlv(pdu_body, p)
    _, _, p = decode_tlv(pdu_body, p)  # error-index
    _, vblist_raw, _ = decode_tlv(pdu_body, p)

    req_id = int.from_bytes(req_raw, "big", signed=True)
    err_status = int.from_bytes(err_raw, "big", signed=True)

    results: list[tuple[str, int, Any]] = []
    vp = 0
    while vp < len(vblist_raw):
        _, vb_raw, vp = decode_tlv(vblist_raw, vp)
        _, oid_raw, ipos = decode_tlv(vb_raw, 0)
        val_tag, val_raw, _ = decode_tlv(vb_raw, ipos)
        results.append((decode_oid(oid_raw), val_tag, decode_value(val_tag, val_raw)))

    return req_id, err_status, results


class _SnmpUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


class AsyncSnmpClient:
    """Cliente SNMPv2c asíncrono ligero sobre UDP."""

    def __init__(self, host: str, community: str = "public", port: int = 161, timeout: float = 2.0) -> None:
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout

    async def _exchange(self, packet: bytes) -> bytes:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SnmpUdpProtocol(fut),
            remote_addr=(self.host, self.port),
        )
        try:
            transport.sendto(packet)
            return await asyncio.wait_for(fut, timeout=self.timeout)
        finally:
            transport.close()

    async def get(self, oids: list[str]) -> dict[str, Any]:
        req_id = random.randint(1, 0x7FFFFFFF)
        pkt = encode_snmp_packet(
            self.community,
            PDU_GET_REQUEST,
            req_id,
            [(oid, encode_tlv(TAG_NULL, b"")) for oid in oids],
        )
        resp = await self._exchange(pkt)
        _, err_status, vbs = decode_snmp_response(resp)
        if err_status != 0:
            return {}
        return {oid: val for oid, tag, val in vbs if tag not in END_OF_MIB_TAGS}

    async def walk(self, base_oid: str, max_entries: int = 1000) -> dict[str, Any]:
        """Recorre un subárbol SNMP usando GetNextRequest (máxima compatibilidad con switches)."""
        results: dict[str, Any] = {}
        current_oid = base_oid.strip(".")
        prefix = current_oid + "."

        for _ in range(max_entries):
            req_id = random.randint(1, 0x7FFFFFFF)
            pkt = encode_snmp_packet(
                self.community,
                PDU_GET_NEXT_REQUEST,
                req_id,
                [(current_oid, encode_tlv(TAG_NULL, b""))],
            )
            try:
                resp = await self._exchange(pkt)
            except asyncio.TimeoutError:
                break
            _, err_status, vbs = decode_snmp_response(resp)
            if err_status != 0 or not vbs:
                break

            next_oid, tag, val = vbs[0]
            if tag in END_OF_MIB_TAGS or next_oid == current_oid or not next_oid.startswith(prefix):
                break
            results[next_oid] = val
            current_oid = next_oid

        return results


def _bytes_to_str(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace").strip("\x00 \r\n")
    return str(val or "").strip()


def _bytes_to_mac(val: Any) -> str | None:
    if isinstance(val, bytes) and len(val) == 6:
        return ":".join(f"{b:02X}" for b in val)
    return None


def _mac_to_decimal_suffix(mac: str) -> str:
    return ".".join(str(int(octet, 16)) for octet in mac.split(":"))


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text.strip())
        return True
    except ValueError:
        return False


async def _resolve_target_to_mac(target: str, seed_client: AsyncSnmpClient) -> tuple[str | None, list[str]]:
    """Convierte el destino (MAC o IP) en una MAC normalizada."""
    notes: list[str] = []
    norm_mac, _ = normalize_mac(target)
    if norm_mac:
        return norm_mac, notes

    if _is_ipv4(target):
        ip_str = target.strip()
        # 1) Buscar en la tabla ARP local del equipo del técnico
        for row in _read_os_arp_table():
            if row.get("ip") == ip_str and row.get("mac"):
                m, _ = normalize_mac(str(row["mac"]))
                if m:
                    notes.append(f"IP {ip_str} resuelta a MAC {m} mediante la tabla ARP local.")
                    return m, notes

        # 2) Buscar en la tabla ARP del switch inicial por SNMP (ipNetToMediaPhysAddress)
        try:
            arp_walk = await seed_client.walk(OID_IP_NET_TO_MEDIA_PHYS, max_entries=500)
            for oid, val in arp_walk.items():
                if oid.endswith("." + ip_str):
                    m = _bytes_to_mac(val)
                    if m:
                        notes.append(f"IP {ip_str} resuelta a MAC {m} mediante la tabla ARP SNMP del switch inicial.")
                        return m, notes
        except Exception:
            pass

    return None, notes


async def _inspect_switch(
    client: AsyncSnmpClient,
    target_mac: str,
) -> dict[str, Any]:
    """Consulta un switch por SNMP para localizar el puerto de salida de una MAC y su vecino LLDP/CDP."""
    sys_info = await client.get([OID_SYS_NAME, OID_SYS_DESCR])
    if not sys_info:
        raise TimeoutError(f"Sin respuesta SNMP desde {client.host}:{client.port} (revisa IP, comunidad o ACL SNMP).")

    sys_name = _bytes_to_str(sys_info.get(OID_SYS_NAME)) or client.host
    sys_descr = _bytes_to_str(sys_info.get(OID_SYS_DESCR)) or None

    # Tablas de interfaces y mapeo bridgePort -> ifIndex
    if_names_raw, if_descrs_raw, if_status_raw, if_speed_raw, if_in_err_raw, if_out_err_raw, bp_if_raw = await asyncio.gather(
        client.walk(OID_IF_NAME, max_entries=500),
        client.walk(OID_IF_DESCR, max_entries=500),
        client.walk(OID_IF_OPER_STATUS, max_entries=500),
        client.walk(OID_IF_HIGH_SPEED, max_entries=500),
        client.walk(OID_IF_IN_ERRORS, max_entries=500),
        client.walk(OID_IF_OUT_ERRORS, max_entries=500),
        client.walk(OID_DOT1D_BASE_PORT_IFINDEX, max_entries=500),
    )

    def _by_last_idx(table: dict[str, Any]) -> dict[int, Any]:
        out: dict[int, Any] = {}
        for oid, v in table.items():
            try:
                out[int(oid.rsplit(".", 1)[-1])] = v
            except ValueError:
                pass
        return out

    if_names = {k: _bytes_to_str(v) for k, v in _by_last_idx(if_names_raw).items()}
    if_descrs = {k: _bytes_to_str(v) for k, v in _by_last_idx(if_descrs_raw).items()}
    if_status = _by_last_idx(if_status_raw)
    if_speed = _by_last_idx(if_speed_raw)
    if_in_err = _by_last_idx(if_in_err_raw)
    if_out_err = _by_last_idx(if_out_err_raw)
    bp_to_ifindex = {k: int(v) for k, v in _by_last_idx(bp_if_raw).items() if isinstance(v, int)}

    # Buscar MAC en Q-BRIDGE-MIB (dot1qTpFdbPort.<vlan>.<mac_dec>) y luego BRIDGE-MIB (dot1dTpFdbPort.<mac_dec>)
    mac_dec = _mac_to_decimal_suffix(target_mac)
    bridge_port: int | None = None
    vlan_id: int | None = None

    qbridge = await client.walk(OID_DOT1Q_TP_FDB_PORT, max_entries=1500)
    for oid, val in qbridge.items():
        if oid.endswith("." + mac_dec) and isinstance(val, int) and val > 0:
            bridge_port = val
            # OID: 1.3.6.1.2.1.17.7.1.2.2.1.2.<vlan>.<o1>.<o2>.<o3>.<o4>.<o5>.<o6>
            rel = oid[len(OID_DOT1Q_TP_FDB_PORT) + 1 :].split(".")
            if len(rel) == 7:
                try:
                    vlan_id = int(rel[0])
                except ValueError:
                    pass
            break

    if bridge_port is None:
        direct_oid = f"{OID_DOT1D_TP_FDB_PORT}.{mac_dec}"
        direct = await client.get([direct_oid])
        if isinstance(direct.get(direct_oid), int) and direct[direct_oid] > 0:
            bridge_port = int(direct[direct_oid])
        else:
            bridge = await client.walk(OID_DOT1D_TP_FDB_PORT, max_entries=1500)
            for oid, val in bridge.items():
                if oid.endswith("." + mac_dec) and isinstance(val, int) and val > 0:
                    bridge_port = val
                    break

    egress_ifindex: int | None = None
    if bridge_port is not None:
        egress_ifindex = bp_to_ifindex.get(bridge_port, bridge_port)

    egress_port = None
    if egress_ifindex is not None:
        egress_port = if_names.get(egress_ifindex) or if_descrs.get(egress_ifindex) or f"ifIndex-{egress_ifindex}"

    # Comprobar vecinos LLDP y CDP en ese puerto de salida
    neighbor_protocol = "NONE"
    neighbor_name: str | None = None
    neighbor_ip: str | None = None
    neighbor_port: str | None = None
    neighbor_is_switch = False

    if egress_ifindex is not None:
        # 1) LLDP-MIB
        lldp_loc_id, lldp_rem_sys, lldp_rem_port, lldp_rem_man, lldp_rem_cap = await asyncio.gather(
            client.walk(OID_LLDP_LOC_PORT_ID, max_entries=300),
            client.walk(OID_LLDP_REM_SYS_NAME, max_entries=300),
            client.walk(OID_LLDP_REM_PORT_ID, max_entries=300),
            client.walk(OID_LLDP_REM_MAN_ADDR_IFID, max_entries=300),
            client.walk(OID_LLDP_REM_SYS_CAP_ENABLED, max_entries=300),
        )

        # Relacionar lldpLocPortNum con nuestro egress_ifindex / bridge_port / port_name
        candidate_loc_nums: set[int] = {egress_ifindex}
        if bridge_port is not None:
            candidate_loc_nums.add(bridge_port)
        for oid, val in lldp_loc_id.items():
            loc_num = int(oid.rsplit(".", 1)[-1])
            loc_str = _bytes_to_str(val)
            if egress_port and loc_str.lower() == egress_port.lower():
                candidate_loc_nums.add(loc_num)

        # lldpRemSysName.<timeMark>.<locPortNum>.<remIndex>
        matched_key: tuple[str, str, str] | None = None
        for oid, val in lldp_rem_sys.items():
            rel = oid[len(OID_LLDP_REM_SYS_NAME) + 1 :].split(".")
            if len(rel) >= 3:
                try:
                    loc_num = int(rel[1])
                except ValueError:
                    continue
                if loc_num in candidate_loc_nums:
                    matched_key = (rel[0], rel[1], rel[2])
                    neighbor_name = _bytes_to_str(val)
                    neighbor_protocol = "LLDP"
                    break

        if matched_key:
            key_prefix = ".".join(matched_key)
            p_val = lldp_rem_port.get(f"{OID_LLDP_REM_PORT_ID}.{key_prefix}")
            if p_val is not None:
                neighbor_port = _bytes_to_str(p_val)

            # Management IPv4 codificada en el sufijo OID:
            # lldpRemManAddrIfId.<tm>.<loc>.<idx>.<subtype=1>.<len=4>.<a.b.c.d>
            man_prefix = f"{OID_LLDP_REM_MAN_ADDR_IFID}.{key_prefix}."
            for oid in lldp_rem_man:
                if oid.startswith(man_prefix):
                    tail = oid[len(man_prefix) :].split(".")
                    if len(tail) >= 6 and tail[0] == "1" and tail[1] == "4":
                        neighbor_ip = ".".join(tail[2:6])
                        break

            cap_val = lldp_rem_cap.get(f"{OID_LLDP_REM_SYS_CAP_ENABLED}.{key_prefix}")
            if isinstance(cap_val, bytes) and cap_val:
                # En LLDP-MIB BITS (RFC 2578), bit 2 (Bridge) es 0x20 en el primer byte;
                # también aceptamos si tiene management IP (switch/router)
                first_byte = cap_val[0]
                if (first_byte & 0x20) or (first_byte & 0x08) or neighbor_ip:
                    neighbor_is_switch = True
            elif neighbor_ip:
                neighbor_is_switch = True

        # 2) Fallback: CISCO-CDP-MIB (indexado directamente por <ifIndex>.<deviceIndex>)
        if neighbor_protocol == "NONE":
            cdp_dev, cdp_port, cdp_addr, cdp_cap = await asyncio.gather(
                client.walk(OID_CDP_CACHE_DEVICE_ID, max_entries=300),
                client.walk(OID_CDP_CACHE_DEVICE_PORT, max_entries=300),
                client.walk(OID_CDP_CACHE_ADDRESS, max_entries=300),
                client.walk(OID_CDP_CACHE_CAPABILITIES, max_entries=300),
            )
            cdp_prefix = f"{OID_CDP_CACHE_DEVICE_ID}.{egress_ifindex}."
            for oid, val in cdp_dev.items():
                if oid.startswith(cdp_prefix):
                    dev_idx = oid.rsplit(".", 1)[-1]
                    neighbor_protocol = "CDP"
                    neighbor_name = _bytes_to_str(val)
                    p_val = cdp_port.get(f"{OID_CDP_CACHE_DEVICE_PORT}.{egress_ifindex}.{dev_idx}")
                    if p_val is not None:
                        neighbor_port = _bytes_to_str(p_val)
                    a_val = cdp_addr.get(f"{OID_CDP_CACHE_ADDRESS}.{egress_ifindex}.{dev_idx}")
                    if isinstance(a_val, bytes) and len(a_val) == 4:
                        neighbor_ip = socket.inet_ntoa(a_val)
                    c_val = cdp_cap.get(f"{OID_CDP_CACHE_CAPABILITIES}.{egress_ifindex}.{dev_idx}")
                    if isinstance(c_val, bytes) and len(c_val) >= 4:
                        cap_bits = struct.unpack("!I", c_val[:4])[0]
                        neighbor_is_switch = bool(cap_bits & (0x01 | 0x02 | 0x08))
                    elif neighbor_ip:
                        neighbor_is_switch = True
                    break

    return {
        "sys_name": sys_name,
        "sys_descr": sys_descr,
        "egress_if_index": egress_ifindex,
        "egress_port": egress_port,
        "egress_speed_mbps": int(if_speed[egress_ifindex]) if egress_ifindex in if_speed and isinstance(if_speed[egress_ifindex], int) else None,
        "egress_oper_status": IF_OPER_STATUS_MAP.get(if_status.get(egress_ifindex), None) if egress_ifindex is not None else None,
        "egress_in_errors": int(if_in_err[egress_ifindex]) if egress_ifindex in if_in_err and isinstance(if_in_err[egress_ifindex], int) else None,
        "egress_out_errors": int(if_out_err[egress_ifindex]) if egress_ifindex in if_out_err and isinstance(if_out_err[egress_ifindex], int) else None,
        "vlan_id": vlan_id,
        "neighbor_protocol": neighbor_protocol,
        "neighbor_name": neighbor_name,
        "neighbor_ip": neighbor_ip,
        "neighbor_port": neighbor_port,
        "neighbor_is_switch": neighbor_is_switch,
    }


async def trace_l2_switches(req: SnmpTraceRequest) -> SnmpTraceResponse:
    """Sigue una dirección MAC salto a salto entre switches gestionados por SNMP (FDB + LLDP/CDP)."""
    warnings: list[str] = []
    hops: list[SnmpSwitchHop] = []

    seed_client = AsyncSnmpClient(
        host=req.seed_switch_ip.strip(),
        community=req.community,
        port=req.port,
        timeout=req.timeout_sec,
    )

    target_mac, resolve_notes = await _resolve_target_to_mac(req.target, seed_client)
    warnings.extend(resolve_notes)

    if not target_mac:
        return SnmpTraceResponse(
            target_input=req.target,
            seed_switch_ip=req.seed_switch_ip,
            warnings=[
                f"No se pudo interpretar ni resolver '{req.target}' como una dirección MAC válida. "
                "Introduce una MAC (AA:BB:CC:DD:EE:FF) o una IP presente en la tabla ARP."
            ],
        )

    mac_info = await mac_oui_service.lookup(target_mac, allow_online=True)
    current_ip = req.seed_switch_ip.strip()
    visited: set[str] = set()
    reached_endpoint = False
    endpoint_switch: str | None = None
    endpoint_port: str | None = None

    for hop_idx in range(1, req.max_hops + 1):
        if current_ip in visited:
            warnings.append(f"Bucle de topología detectado al volver a {current_ip}. Traza detenida.")
            break
        visited.add(current_ip)

        client = AsyncSnmpClient(
            host=current_ip,
            community=req.community,
            port=req.port,
            timeout=req.timeout_sec,
        )
        try:
            info = await _inspect_switch(client, target_mac)
        except Exception as exc:
            hops.append(
                SnmpSwitchHop(
                    hop_index=hop_idx,
                    switch_ip=current_ip,
                    next_hop_type="error",
                    notes=[f"Error SNMP en {current_ip}: {exc}"],
                )
            )
            warnings.append(f"No se pudo consultar el switch {current_ip}: {exc}")
            break

        notes: list[str] = []
        in_err = info["egress_in_errors"] or 0
        out_err = info["egress_out_errors"] or 0
        if in_err > 0 or out_err > 0:
            notes.append(f"Atención: el puerto {info['egress_port']} acumula {in_err} errores RX y {out_err} errores TX.")

        if info["egress_if_index"] is None:
            notes.append(
                f"La MAC {target_mac} no figura en la tabla FDB de {info['sys_name']}. "
                "Puede haber expirado (aging time) o pertenecer a otra VLAN."
            )
            hops.append(
                SnmpSwitchHop(
                    hop_index=hop_idx,
                    switch_ip=current_ip,
                    sys_name=info["sys_name"],
                    sys_descr=info["sys_descr"],
                    next_hop_type="unknown",
                    notes=notes,
                )
            )
            break

        # ¿El puerto de salida lleva a otro switch gestionado?
        if info["neighbor_is_switch"] and info["neighbor_ip"]:
            next_ip = str(info["neighbor_ip"])
            next_type = "loop" if next_ip in visited else "switch"
            notes.append(
                f"Enlace troncal hacia {info['neighbor_name'] or next_ip} "
                f"(puerto remoto: {info['neighbor_port'] or 'N/D'}) vía {info['neighbor_protocol']}."
            )
            hops.append(
                SnmpSwitchHop(
                    hop_index=hop_idx,
                    switch_ip=current_ip,
                    sys_name=info["sys_name"],
                    sys_descr=info["sys_descr"],
                    egress_if_index=info["egress_if_index"],
                    egress_port=info["egress_port"],
                    egress_speed_mbps=info["egress_speed_mbps"],
                    egress_oper_status=info["egress_oper_status"],
                    egress_in_errors=info["egress_in_errors"],
                    egress_out_errors=info["egress_out_errors"],
                    vlan_id=info["vlan_id"],
                    next_hop_type=next_type,  # type: ignore[arg-type]
                    next_device_name=info["neighbor_name"],
                    next_device_ip=next_ip,
                    next_device_port=info["neighbor_port"],
                    discovery_protocol=info["neighbor_protocol"],  # type: ignore[arg-type]
                    notes=notes,
                )
            )
            if next_type == "loop":
                warnings.append(f"Vecino {next_ip} ya visitado; se detiene para evitar bucles.")
                break
            current_ip = next_ip
            continue

        # Sin switch vecino en ese puerto -> Puerto de acceso final del dispositivo
        reached_endpoint = True
        endpoint_switch = info["sys_name"] or current_ip
        endpoint_port = info["egress_port"]
        notes.append(
            f"Puerto final de acceso localizado en {endpoint_switch} -> {endpoint_port} "
            f"(sin vecino switch LLDP/CDP en este puerto)."
        )
        hops.append(
            SnmpSwitchHop(
                hop_index=hop_idx,
                switch_ip=current_ip,
                sys_name=info["sys_name"],
                sys_descr=info["sys_descr"],
                egress_if_index=info["egress_if_index"],
                egress_port=info["egress_port"],
                egress_speed_mbps=info["egress_speed_mbps"],
                egress_oper_status=info["egress_oper_status"],
                egress_in_errors=info["egress_in_errors"],
                egress_out_errors=info["egress_out_errors"],
                vlan_id=info["vlan_id"],
                next_hop_type="endpoint",
                next_device_name=info["neighbor_name"] or mac_info.vendor,
                next_device_port=info["neighbor_port"],
                discovery_protocol=info["neighbor_protocol"] if info["neighbor_protocol"] != "NONE" else "FDB",  # type: ignore[arg-type]
                notes=notes,
            )
        )
        break

    return SnmpTraceResponse(
        target_input=req.target,
        target_mac=target_mac,
        target_vendor=mac_info.vendor,
        seed_switch_ip=req.seed_switch_ip,
        total_switch_hops=len(hops),
        reached_endpoint_port=reached_endpoint,
        endpoint_switch=endpoint_switch,
        endpoint_port=endpoint_port,
        hops=hops,
        warnings=warnings,
    )


async def inspect_switch_ports(req: SnmpPortsRequest) -> SnmpPortsResponse:
    """Inspecciona la tabla completa de puertos de un switch por SNMP (estado, velocidad, alias, errores y vecinos)."""
    ip = req.switch_ip.strip()
    client = AsyncSnmpClient(host=ip, community=req.community, port=req.port, timeout=req.timeout_sec)

    try:
        sys_info = await client.get([OID_SYS_NAME, OID_SYS_DESCR])
    except Exception as exc:
        return SnmpPortsResponse(
            switch_ip=ip,
            warnings=[f"Sin respuesta SNMP desde {ip}:{req.port}: {exc}"],
        )

    if not sys_info:
        return SnmpPortsResponse(
            switch_ip=ip,
            warnings=[f"El switch {ip} no devolvió sysName/sysDescr (revisa comunidad SNMP o ACL)."],
        )

    sys_name = _bytes_to_str(sys_info.get(OID_SYS_NAME)) or ip
    sys_descr = _bytes_to_str(sys_info.get(OID_SYS_DESCR)) or None

    (
        if_names_raw,
        if_descrs_raw,
        if_alias_raw,
        if_admin_raw,
        if_oper_raw,
        if_speed_raw,
        if_in_err_raw,
        if_out_err_raw,
        lldp_loc_raw,
        lldp_rem_sys_raw,
        lldp_rem_port_raw,
        cdp_dev_raw,
        cdp_port_raw,
    ) = await asyncio.gather(
        client.walk(OID_IF_NAME, max_entries=500),
        client.walk(OID_IF_DESCR, max_entries=500),
        client.walk(OID_IF_ALIAS, max_entries=500),
        client.walk(OID_IF_ADMIN_STATUS, max_entries=500),
        client.walk(OID_IF_OPER_STATUS, max_entries=500),
        client.walk(OID_IF_HIGH_SPEED, max_entries=500),
        client.walk(OID_IF_IN_ERRORS, max_entries=500),
        client.walk(OID_IF_OUT_ERRORS, max_entries=500),
        client.walk(OID_LLDP_LOC_PORT_ID, max_entries=300),
        client.walk(OID_LLDP_REM_SYS_NAME, max_entries=300),
        client.walk(OID_LLDP_REM_PORT_ID, max_entries=300),
        client.walk(OID_CDP_CACHE_DEVICE_ID, max_entries=300),
        client.walk(OID_CDP_CACHE_DEVICE_PORT, max_entries=300),
    )

    def _by_last(tbl: dict[str, Any]) -> dict[int, Any]:
        out: dict[int, Any] = {}
        for oid, v in tbl.items():
            try:
                out[int(oid.rsplit(".", 1)[-1])] = v
            except ValueError:
                pass
        return out

    if_names = {k: _bytes_to_str(v) for k, v in _by_last(if_names_raw).items()}
    if_descrs = {k: _bytes_to_str(v) for k, v in _by_last(if_descrs_raw).items()}
    if_alias = {k: _bytes_to_str(v) for k, v in _by_last(if_alias_raw).items()}
    if_admin = _by_last(if_admin_raw)
    if_oper = _by_last(if_oper_raw)
    if_speed = _by_last(if_speed_raw)
    if_in_err = _by_last(if_in_err_raw)
    if_out_err = _by_last(if_out_err_raw)

    # Mapear vecinos LLDP por locPortNum y por nombre de puerto
    lldp_by_loc: dict[int, tuple[str, str | None]] = {}
    for oid, val in lldp_rem_sys_raw.items():
        rel = oid[len(OID_LLDP_REM_SYS_NAME) + 1 :].split(".")
        if len(rel) >= 3:
            try:
                loc_num = int(rel[1])
            except ValueError:
                continue
            rem_name = _bytes_to_str(val)
            rem_port_raw = lldp_rem_port_raw.get(f"{OID_LLDP_REM_PORT_ID}.{'.'.join(rel[:3])}")
            rem_port = _bytes_to_str(rem_port_raw) if rem_port_raw is not None else None
            lldp_by_loc[loc_num] = (rem_name, rem_port)

    lldp_by_name: dict[str, tuple[str, str | None]] = {}
    for oid, val in lldp_loc_raw.items():
        try:
            loc_num = int(oid.rsplit(".", 1)[-1])
        except ValueError:
            continue
        if loc_num in lldp_by_loc:
            lldp_by_name[_bytes_to_str(val).lower()] = lldp_by_loc[loc_num]

    # Mapear vecinos CDP por ifIndex
    cdp_by_if: dict[int, tuple[str, str | None]] = {}
    for oid, val in cdp_dev_raw.items():
        rel = oid[len(OID_CDP_CACHE_DEVICE_ID) + 1 :].split(".")
        if len(rel) >= 2:
            try:
                idx = int(rel[0])
            except ValueError:
                continue
            rem_name = _bytes_to_str(val)
            rem_port_raw = cdp_port_raw.get(f"{OID_CDP_CACHE_DEVICE_PORT}.{rel[0]}.{rel[1]}")
            rem_port = _bytes_to_str(rem_port_raw) if rem_port_raw is not None else None
            cdp_by_if[idx] = (rem_name, rem_port)

    all_indices = sorted(set(if_names.keys()) | set(if_descrs.keys()) | set(if_oper.keys()))
    ports: list[SnmpSwitchPortInfo] = []
    up_count = 0
    err_count = 0

    for idx in all_indices:
        name = if_names.get(idx) or if_descrs.get(idx) or f"ifIndex-{idx}"
        alias = if_alias.get(idx) or None
        admin_st = IF_OPER_STATUS_MAP.get(if_admin.get(idx))
        oper_st = IF_OPER_STATUS_MAP.get(if_oper.get(idx))
        speed = int(if_speed[idx]) if isinstance(if_speed.get(idx), int) else None
        in_e = int(if_in_err[idx]) if isinstance(if_in_err.get(idx), int) else 0
        out_e = int(if_out_err[idx]) if isinstance(if_out_err.get(idx), int) else 0

        if oper_st == "up":
            up_count += 1
        if in_e > 0 or out_e > 0:
            err_count += 1

        nb_name: str | None = None
        nb_port: str | None = None
        nb_proto: str | None = None

        if name.lower() in lldp_by_name:
            nb_name, nb_port = lldp_by_name[name.lower()]
            nb_proto = "LLDP"
        elif idx in lldp_by_loc:
            nb_name, nb_port = lldp_by_loc[idx]
            nb_proto = "LLDP"
        elif idx in cdp_by_if:
            nb_name, nb_port = cdp_by_if[idx]
            nb_proto = "CDP"

        ports.append(
            SnmpSwitchPortInfo(
                if_index=idx,
                name=name,
                alias=alias,
                admin_status=admin_st,
                oper_status=oper_st,
                speed_mbps=speed,
                in_errors=in_e,
                out_errors=out_e,
                neighbor_name=nb_name,
                neighbor_port=nb_port,
                neighbor_protocol=nb_proto,
            )
        )

    return SnmpPortsResponse(
        switch_ip=ip,
        sys_name=sys_name,
        sys_descr=sys_descr,
        total_ports=len(ports),
        up_ports=up_count,
        error_ports=err_count,
        ports=ports,
    )

