"""Packet capture sensor for Device 1 using Scapy/Npcap with Windows raw-socket fallback.

Captures only authorized traffic reaching the selected Device 1 interface,
deduplicates packets, parses IP/TCP/UDP metadata, and reports genuine driver/permission
diagnostics without fabricating packet telemetry.
"""

from __future__ import annotations

import ctypes
import logging
import os
import platform
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional

logger = logging.getLogger("cybershield.sensor.capture")

try:
    from scapy.all import AsyncSniffer, conf as scapy_conf, IP, TCP, UDP, ICMP  # type: ignore

    SCAPY_AVAILABLE = True
except Exception as exc:  # pragma: no cover
    SCAPY_AVAILABLE = False
    scapy_conf = None
    AsyncSniffer = None
    logger.warning("Scapy import unavailable: %s", exc)


@dataclass
class CapturedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    total_len: int
    payload_len: int
    syn_flag: int = 0
    ack_flag: int = 0
    psh_flag: int = 0
    rst_flag: int = 0
    fin_flag: int = 0
    tcp_window: Optional[int] = None
    ip_id: int = 0
    seq_num: int = 0


def is_npcap_installed() -> bool:
    if platform.system() != "Windows":
        return True
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    return (sys_root / "Npcap" / "wpcap.dll").exists() or (sys_root / "wpcap.dll").exists()


def is_admin_user() -> bool:
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def list_network_interfaces() -> List[Dict[str, Any]]:
    """Return available network interfaces with IPv4 addresses."""
    interfaces: List[Dict[str, Any]] = []
    seen_ips = set()

    if SCAPY_AVAILABLE and scapy_conf is not None:
        try:
            for iface in scapy_conf.ifaces.values():
                ip = getattr(iface, "ip", None)
                if not ip or ip == "0.0.0.0":
                    continue
                name = getattr(iface, "name", "") or str(iface)
                dev = getattr(iface, "network_name", None) or name
                is_loopback = ip.startswith("127.") or "loopback" in name.lower()
                interfaces.append(
                    {
                        "id": dev,
                        "name": name,
                        "ip": ip,
                        "mac": getattr(iface, "mac", None),
                        "description": getattr(iface, "description", name),
                        "is_loopback": is_loopback,
                    }
                )
                seen_ips.add(ip)
        except Exception as exc:
            logger.warning("Failed listing Scapy interfaces: %s", exc)

    if not interfaces:
        # Fallback interface discovery via hostname
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
                ip = info[4][0]
                if ip not in seen_ips:
                    interfaces.append(
                        {
                            "id": ip,
                            "name": f"Interface ({ip})",
                            "ip": ip,
                            "mac": None,
                            "description": f"IPv4 {ip}",
                            "is_loopback": ip.startswith("127."),
                        }
                    )
                    seen_ips.add(ip)
        except Exception:
            pass

    if "127.0.0.1" not in seen_ips:
        interfaces.append(
            {
                "id": "127.0.0.1",
                "name": "Loopback",
                "ip": "127.0.0.1",
                "mac": None,
                "description": "Local Loopback (127.0.0.1)",
                "is_loopback": True,
            }
        )

    # Prefer non-link-local LAN IP first (e.g. 10.x, 192.168.x, 172.16-31.x)
    def sort_key(item: Dict[str, Any]):
        ip = item["ip"]
        is_apipa = ip.startswith("169.254.")
        return (item["is_loopback"], is_apipa, ip)

    interfaces.sort(key=sort_key)
    return interfaces


def get_capture_capabilities() -> Dict[str, Any]:
    npcap_ok = is_npcap_installed()
    admin_ok = is_admin_user()
    if SCAPY_AVAILABLE and npcap_ok:
        backend = "scapy_npcap"
        can_capture = True
        message = "Scapy + Npcap driver available for packet capture."
    elif platform.system() == "Windows" and admin_ok:
        backend = "windows_raw_socket"
        can_capture = True
        message = (
            "Npcap not detected; Windows Administrator raw socket (SIO_RCVALL) fallback available."
        )
    elif platform.system() != "Windows" and SCAPY_AVAILABLE and admin_ok:
        backend = "scapy_libpcap"
        can_capture = True
        message = "Scapy + libpcap available with elevated privileges."
    else:
        backend = "unavailable"
        can_capture = False
        message = (
            "Live packet capture requires Npcap (https://npcap.com) or running FastAPI as "
            "Administrator (for Windows raw socket SIO_RCVALL capture)."
        )

    return {
        "scapy_available": SCAPY_AVAILABLE,
        "npcap_installed": npcap_ok,
        "is_admin": admin_ok,
        "recommended_backend": backend,
        "live_capture_ready": can_capture,
        "message": message,
    }


def parse_ipv4_packet_bytes(raw_bytes: bytes, timestamp: Optional[float] = None) -> Optional[CapturedPacket]:
    """Parse raw IPv4 packet bytes (starting at IP header) into a CapturedPacket."""
    if len(raw_bytes) < 20:
        return None
    ver_ihl = raw_bytes[0]
    version = ver_ihl >> 4
    if version != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw_bytes) < ihl:
        return None

    total_len, ip_id, _, _, proto_num = struct.unpack("!HHBBH", raw_bytes[2:10])
    # Re-unpack exact offsets: total_len (2:4), ip_id (4:6), flags_frag (6:8), ttl (8), proto (9)
    total_len = struct.unpack("!H", raw_bytes[2:4])[0]
    ip_id = struct.unpack("!H", raw_bytes[4:6])[0]
    proto_num = raw_bytes[9]
    src_ip = socket.inet_ntoa(raw_bytes[12:16])
    dst_ip = socket.inet_ntoa(raw_bytes[16:20])

    ts = timestamp if timestamp is not None else time.time()
    effective_total = min(total_len, len(raw_bytes)) if total_len >= ihl else len(raw_bytes)

    if proto_num == 6 and len(raw_bytes) >= ihl + 20:  # TCP
        src_port, dst_port, seq_num, _ack_num, data_off_flags, window = struct.unpack(
            "!HHIIHH", raw_bytes[ihl : ihl + 16]
        )
        tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
        flags = data_off_flags & 0x3F
        payload_len = max(0, effective_total - ihl - max(20, tcp_hdr_len))
        return CapturedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol="TCP",
            total_len=effective_total,
            payload_len=payload_len,
            fin_flag=1 if (flags & 0x01) else 0,
            syn_flag=1 if (flags & 0x02) else 0,
            rst_flag=1 if (flags & 0x04) else 0,
            psh_flag=1 if (flags & 0x08) else 0,
            ack_flag=1 if (flags & 0x10) else 0,
            tcp_window=window,
            ip_id=ip_id,
            seq_num=seq_num,
        )

    if proto_num == 17 and len(raw_bytes) >= ihl + 8:  # UDP
        src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", raw_bytes[ihl : ihl + 8])
        payload_len = max(0, effective_total - ihl - 8)
        return CapturedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol="UDP",
            total_len=effective_total,
            payload_len=payload_len,
            ip_id=ip_id,
        )

    if proto_num == 1:  # ICMP
        payload_len = max(0, effective_total - ihl - 8)
        return CapturedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=0,
            dst_port=0,
            protocol="ICMP",
            total_len=effective_total,
            payload_len=payload_len,
            ip_id=ip_id,
        )

    return None


def scapy_packet_to_captured(pkt) -> Optional[CapturedPacket]:
    """Convert a Scapy packet object into a normalized CapturedPacket."""
    if not SCAPY_AVAILABLE or IP not in pkt:
        return None
    ip_layer = pkt[IP]
    ts = float(getattr(pkt, "time", time.time()))
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)
    total_len = int(ip_layer.len or len(pkt))
    ip_id = int(getattr(ip_layer, "id", 0) or 0)

    if TCP in pkt:
        tcp = pkt[TCP]
        flags = int(tcp.flags)
        payload_len = len(bytes(tcp.payload)) if tcp.payload else 0
        return CapturedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            protocol="TCP",
            total_len=total_len,
            payload_len=payload_len,
            fin_flag=1 if (flags & 0x01) else 0,
            syn_flag=1 if (flags & 0x02) else 0,
            rst_flag=1 if (flags & 0x04) else 0,
            psh_flag=1 if (flags & 0x08) else 0,
            ack_flag=1 if (flags & 0x10) else 0,
            tcp_window=int(tcp.window),
            ip_id=ip_id,
            seq_num=int(tcp.seq or 0),
        )

    if UDP in pkt:
        udp = pkt[UDP]
        payload_len = len(bytes(udp.payload)) if udp.payload else 0
        return CapturedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            protocol="UDP",
            total_len=total_len,
            payload_len=payload_len,
            ip_id=ip_id,
        )

    if ICMP in pkt:
        return CapturedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=0,
            dst_port=0,
            protocol="ICMP",
            total_len=total_len,
            payload_len=max(0, total_len - 28),
            ip_id=ip_id,
        )

    return None


class NetworkPacketSensor:
    """Thread-safe packet capture engine for Device 1."""

    def __init__(self, on_packet: Optional[Callable[[CapturedPacket], None]] = None) -> None:
        self._lock = threading.Lock()
        self._on_packet = on_packet
        self._sniffer = None
        self._raw_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._recent_dedup: Deque[tuple] = deque(maxlen=4096)
        self._recent_dedup_set: set = set()

        self.is_running: bool = False
        self.capture_backend: str = "idle"
        self.selected_interface: Optional[str] = None
        self.interface_ip: Optional[str] = None
        self.capture_filter: str = ""
        self.ignore_ports: set[int] = {5432, 8545}  # Exclude internal PostgreSQL/Hardhat chatter
        self.packets_captured: int = 0
        self.packets_matched: int = 0
        self.duplicates_dropped: int = 0
        self.bytes_captured: int = 0
        self.started_at: Optional[float] = None
        self.last_packet_at: Optional[float] = None
        self.last_error: Optional[str] = None

    def set_packet_callback(self, callback: Callable[[CapturedPacket], None]) -> None:
        self._on_packet = callback

    def _is_duplicate(self, pkt: CapturedPacket) -> bool:
        # 50ms bucket prevents OS/Npcap loopback or dual-hook duplicate packet counting
        ts_bucket = int(pkt.timestamp * 20)
        key = (
            ts_bucket,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.protocol,
            pkt.src_port,
            pkt.dst_port,
            pkt.ip_id,
            pkt.seq_num,
            pkt.total_len,
        )
        if key in self._recent_dedup_set:
            return True
        if len(self._recent_dedup) == self._recent_dedup.maxlen:
            oldest = self._recent_dedup.popleft()
            self._recent_dedup_set.discard(oldest)
        self._recent_dedup.append(key)
        self._recent_dedup_set.add(key)
        return False

    def _matches_target_scope(self, pkt: CapturedPacket) -> bool:
        # Only capture flows involving Device 1's selected IP (incoming or return traffic)
        if self.interface_ip and pkt.src_ip != self.interface_ip and pkt.dst_ip != self.interface_ip:
            return False
        if pkt.src_port in self.ignore_ports or pkt.dst_port in self.ignore_ports:
            return False
        return True

    def ingest_packet(self, pkt: CapturedPacket) -> bool:
        """Validate, deduplicate, count, and forward a normalized packet to the flow aggregator."""
        with self._lock:
            self.packets_captured += 1
            if not self._matches_target_scope(pkt):
                return False
            if self._is_duplicate(pkt):
                self.duplicates_dropped += 1
                return False
            self.packets_matched += 1
            self.bytes_captured += pkt.total_len
            self.last_packet_at = pkt.timestamp

        if self._on_packet is not None:
            self._on_packet(pkt)
        return True

    def _handle_scapy_packet(self, raw_pkt) -> None:
        parsed = scapy_packet_to_captured(raw_pkt)
        if parsed is not None:
            self.ingest_packet(parsed)

    def _raw_socket_loop(self, bind_ip: str) -> None:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((bind_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.settimeout(0.5)

            while not self._stop_event.is_set():
                try:
                    raw_data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                parsed = parse_ipv4_packet_bytes(raw_data, timestamp=time.time())
                if parsed is not None:
                    self.ingest_packet(parsed)
        except Exception as exc:
            logger.error("Raw socket capture error on %s: %s", bind_ip, exc)
            with self._lock:
                self.last_error = str(exc)
                self.is_running = False
        finally:
            if sock is not None:
                try:
                    sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except Exception:
                    pass
                try:
                    sock.close()
                except Exception:
                    pass

    def start(
        self,
        interface_id: Optional[str] = None,
        capture_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if self.is_running:
                return self.get_status()

            ifaces = list_network_interfaces()
            chosen = None
            if interface_id:
                for item in ifaces:
                    if item["id"] == interface_id or item["ip"] == interface_id or item["name"] == interface_id:
                        chosen = item
                        break
            if chosen is None and ifaces:
                chosen = ifaces[0]

            if chosen is None:
                self.last_error = "No IPv4 network interface found."
                raise RuntimeError(self.last_error)

            self.selected_interface = chosen["name"]
            self.interface_ip = chosen["ip"]
            self.capture_filter = (
                capture_filter.strip()
                if capture_filter and capture_filter.strip()
                else f"ip host {self.interface_ip} and (tcp or udp)"
            )
            self.last_error = None
            self._stop_event.clear()

            caps = get_capture_capabilities()
            if not caps["live_capture_ready"]:
                self.last_error = caps["message"]
                raise PermissionError(self.last_error)

            if caps["recommended_backend"] in ("scapy_npcap", "scapy_libpcap"):
                try:
                    self._sniffer = AsyncSniffer(
                        iface=chosen["id"],
                        filter=self.capture_filter,
                        prn=self._handle_scapy_packet,
                        store=False,
                    )
                    self._sniffer.start()
                    self.capture_backend = caps["recommended_backend"]
                except Exception as exc:
                    self.last_error = f"Scapy capture start failed on {chosen['name']}: {exc}"
                    self._sniffer = None
                    raise RuntimeError(self.last_error) from exc
            else:
                # Test raw socket permission synchronously before launching thread
                test_sock = None
                try:
                    test_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                    test_sock.bind((self.interface_ip, 0))
                    test_sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                    test_sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except Exception as exc:
                    self.last_error = f"Raw socket capture failed on {self.interface_ip}: {exc}"
                    raise PermissionError(self.last_error) from exc
                finally:
                    if test_sock is not None:
                        test_sock.close()

                self._raw_thread = threading.Thread(
                    target=self._raw_socket_loop,
                    args=(self.interface_ip,),
                    daemon=True,
                )
                self._raw_thread.start()
                self.capture_backend = "windows_raw_socket"

            self.is_running = True
            self.started_at = time.time()
            return self.get_status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
            if self._raw_thread is not None and self._raw_thread.is_alive():
                self._raw_thread.join(timeout=2.0)
            self._raw_thread = None
            self.is_running = False
            self.capture_backend = "idle"
            return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        elapsed = max(0.001, time.time() - self.started_at) if (self.is_running and self.started_at) else 0.0
        pkt_rate = round(self.packets_matched / elapsed, 2) if elapsed > 0 else 0.0
        return {
            "is_running": self.is_running,
            "capture_backend": self.capture_backend,
            "selected_interface": self.selected_interface,
            "target_ip": self.interface_ip,
            "capture_filter": self.capture_filter,
            "packets_captured": self.packets_captured,
            "packets_matched": self.packets_matched,
            "duplicates_dropped": self.duplicates_dropped,
            "bytes_captured": self.bytes_captured,
            "incoming_packet_rate": pkt_rate,
            "last_packet_at": self.last_packet_at,
            "last_error": self.last_error,
            "capabilities": get_capture_capabilities(),
        }
