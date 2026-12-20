"""Captura pasiva L2 nativa sin Scapy: AF_PACKET en Linux y ctypes sobre wpcap.dll (Npcap) en Windows."""

from __future__ import annotations

import ctypes
import os
import platform
import select
import socket
import struct
import time
from collections.abc import Callable
from pathlib import Path


def _find_windows_wpcap() -> Path | None:
    if os.name != "nt":
        return None
    sysroot = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = [
        sysroot / "System32" / "Npcap" / "wpcap.dll",
        sysroot / "System32" / "wpcap.dll",
    ]
    for path in candidates:
        if path.exists():
            return path
    return None


def is_npcap_installed() -> bool:
    """Devuelve True si el driver Npcap/WinPcap (`wpcap.dll`) está presente en Windows."""
    return _find_windows_wpcap() is not None


def is_l2_capture_ready() -> bool:
    """Indica si el sistema tiene capacidad de captura L2 (Linux AF_PACKET o Windows Npcap)."""
    system = platform.system().lower()
    if system == "linux":
        return hasattr(socket, "AF_PACKET")
    if system == "windows":
        return is_npcap_installed()
    return False


def _is_lldp_or_cdp_frame(frame: bytes) -> bool:
    """Filtro rápido en espacio de usuario para tramas LLDP (0x88cc) y CDP (01:00:0c:cc:cc:cc)."""
    if len(frame) < 14:
        return False
    # Destino Cisco CDP / VTP / UDLD
    if frame[0:6] == b"\x01\x00\x0c\xcc\xcc\xcc":
        return True
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x88CC:
        return True
    # Trama con etiqueta 802.1Q VLAN
    if ethertype == 0x8100 and len(frame) >= 18:
        inner = struct.unpack("!H", frame[16:18])[0]
        if inner == 0x88CC:
            return True
    return False


def _sniff_linux_af_packet(
    interface: str,
    duration_sec: float,
    on_frame: Callable[[bytes], None],
) -> None:
    """Captura tramas LLDP/CDP en Linux usando AF_PACKET nativo (cero dependencias externas)."""
    af_packet = getattr(socket, "AF_PACKET", None)
    if af_packet is None:
        raise RuntimeError("AF_PACKET no disponible en esta plataforma.")

    sock = socket.socket(af_packet, socket.SOCK_RAW, socket.ntohs(0x0003))
    try:
        sock.bind((interface, 0))
        sock.setblocking(False)
        deadline = time.monotonic() + duration_sec
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([sock], [], [], min(0.5, remaining))
            if not ready:
                continue
            try:
                raw = sock.recv(4096)
            except BlockingIOError:
                continue
            if _is_lldp_or_cdp_frame(raw):
                on_frame(raw)
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Wrapper mínimo ctypes sobre wpcap.dll (Npcap en Windows)
# ---------------------------------------------------------------------------

class _SockAddr(ctypes.Structure):
    _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_ubyte * 14)]


class _PcapAddr(ctypes.Structure):
    pass


_PcapAddr._fields_ = [
    ("next", ctypes.POINTER(_PcapAddr)),
    ("addr", ctypes.POINTER(_SockAddr)),
    ("netmask", ctypes.POINTER(_SockAddr)),
    ("broadaddr", ctypes.POINTER(_SockAddr)),
    ("dstaddr", ctypes.POINTER(_SockAddr)),
]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(_PcapAddr)),
    ("flags", ctypes.c_uint),
]


class _TimeVal(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapPktHdr(ctypes.Structure):
    _fields_ = [
        ("ts", _TimeVal),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


def _match_windows_pcap_device(
    wpcap: ctypes.CDLL,
    friendly_name: str,
    target_ipv4s: set[str],
) -> bytes:
    """Encuentra el nombre de dispositivo Npcap (`\\Device\\NPF_{...}`) para la interfaz elegida."""
    alldevs = ctypes.POINTER(_PcapIf)()
    errbuf = ctypes.create_string_buffer(256)

    wpcap.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p]
    wpcap.pcap_findalldevs.restype = ctypes.c_int
    wpcap.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]

    if wpcap.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        raise RuntimeError(f"Error listando adaptadores Npcap: {errbuf.value.decode('utf-8', errors='replace')}")

    try:
        candidates: list[tuple[bytes, str, set[str]]] = []
        cur = alldevs
        while cur:
            dev = cur.contents
            dev_name = dev.name or b""
            dev_desc = (dev.description or b"").decode("utf-8", errors="replace")
            ips: set[str] = set()
            addr_ptr = dev.addresses
            while addr_ptr:
                a = addr_ptr.contents
                if a.addr and a.addr.contents.sa_family == socket.AF_INET:
                    data = a.addr.contents.sa_data
                    ips.add(f"{data[2]}.{data[3]}.{data[4]}.{data[5]}")
                addr_ptr = a.next
            candidates.append((dev_name, dev_desc, ips))
            cur = dev.next

        if not candidates:
            raise RuntimeError("Npcap no detectó adaptadores de red activos.")

        # 1) Coincidencia exacta por IPv4 asignada a la interfaz
        if target_ipv4s:
            for dev_name, _, ips in candidates:
                if ips & target_ipv4s:
                    return dev_name

        # 2) Coincidencia por nombre o descripción
        low_friendly = friendly_name.lower()
        for dev_name, dev_desc, _ in candidates:
            if low_friendly in dev_desc.lower() or low_friendly in dev_name.decode("utf-8", errors="ignore").lower():
                return dev_name

        # 3) Primer adaptador con IPv4 o primero disponible
        for dev_name, _, ips in candidates:
            if ips and not all(ip.startswith("127.") for ip in ips):
                return dev_name
        return candidates[0][0]
    finally:
        wpcap.pcap_freealldevs(alldevs)


def _sniff_windows_npcap(
    interface: str,
    target_ipv4s: set[str],
    duration_sec: float,
    on_frame: Callable[[bytes], None],
) -> None:
    """Captura tramas LLDP/CDP en Windows llamando directamente a Npcap (`wpcap.dll`)."""
    dll_path = _find_windows_wpcap()
    if not dll_path:
        raise FileNotFoundError("NPCAP_MISSING")

    # Añadir directorio Npcap al PATH de DLLs si está en System32\Npcap
    if hasattr(os, "add_dll_directory"):
        try:
            os.add_dll_directory(str(dll_path.parent))
        except Exception:
            pass

    wpcap = ctypes.CDLL(str(dll_path))
    dev_name = _match_windows_pcap_device(wpcap, interface, target_ipv4s)

    wpcap.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    wpcap.pcap_open_live.restype = ctypes.c_void_p
    wpcap.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(_PcapPktHdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    wpcap.pcap_next_ex.restype = ctypes.c_int
    wpcap.pcap_close.argtypes = [ctypes.c_void_p]

    errbuf = ctypes.create_string_buffer(256)
    handle = wpcap.pcap_open_live(dev_name, 1600, 1, 250, errbuf)
    if not handle:
        raise PermissionError(
            f"Npcap no pudo abrir el adaptador ({errbuf.value.decode('utf-8', errors='replace')}). "
            "Ejecuta como Administrador."
        )

    try:
        hdr_ptr = ctypes.POINTER(_PcapPktHdr)()
        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
        deadline = time.monotonic() + duration_sec
        while time.monotonic() < deadline:
            rc = wpcap.pcap_next_ex(handle, ctypes.byref(hdr_ptr), ctypes.byref(data_ptr))
            if rc == 1 and hdr_ptr and data_ptr:
                caplen = hdr_ptr.contents.caplen
                if 14 <= caplen <= 4096:
                    raw = bytes(ctypes.string_at(data_ptr, caplen))
                    if _is_lldp_or_cdp_frame(raw):
                        on_frame(raw)
            elif rc < 0:
                break
    finally:
        wpcap.pcap_close(handle)


def capture_lldp_cdp_frames(
    interface: str,
    duration_sec: float,
    on_frame: Callable[[bytes], None],
    interface_ipv4s: set[str] | None = None,
) -> str:
    """Ejecuta la captura pasiva nativa adecuada para el SO actual y devuelve el método usado."""
    system = platform.system().lower()
    if system == "linux":
        _sniff_linux_af_packet(interface, duration_sec, on_frame)
        return "linux_af_packet"
    if system == "windows":
        _sniff_windows_npcap(interface, interface_ipv4s or set(), duration_sec, on_frame)
        return "windows_npcap"
    raise RuntimeError(f"Captura L2 nativa no soportada aún en {platform.system()}.")
