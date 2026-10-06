#!/usr/bin/env python3
"""Windows STA: report signal strength, connection timing and AP MAC (BSSID) for the joined SSID.

Uses only the Python standard library and the Windows wlanapi. Passwords come from
WLAN profiles already saved in the system; this program never reads or stores them.

Timings are reported separately by source:

* Connection time: Windows connection start (event 8000) to completion (event 8001).
  With --connect, the time from calling WlanConnect until the state becomes
  connected is measured as well.
* Connected duration: from completion (event 8001) until now, or until disconnect (event 8003).
* Reconnection gap: disconnect (event 8003) to the next connection to the same SSID
  (event 8001). Event times have millisecond resolution. While the program is running,
  Windows notifications record the same gap live.

The AP MAC exists only for the current association; event history has no BSSID,
so it is unavailable while disconnected.

Windows, Linux and macOS share this file. Without arguments it opens the GUI.
Windows builds a single exe with PyInstaller; Linux and macOS executables must be
built on those systems.

Examples:
  python wifi_sta_monitor.py
  python wifi_sta_gui.py
  python wifi_sta_monitor.py --once
  python wifi_sta_monitor.py --watch 1
  python wifi_sta_monitor.py --connect Askey-Mobile-1 --reconnect
  python wifi_sta_monitor.py --report ssid-reconnect.csv
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import json
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from ctypes import (
    POINTER,
    Structure,
    WinDLL,
    WinError,
    addressof,
    byref,
    cast,
    create_string_buffer,
    create_unicode_buffer,
    memmove,
    sizeof,
    c_char,
    c_ubyte,
    c_uint,
    c_ulonglong,
    c_void_p,
    c_wchar_p,
)
from ctypes.wintypes import (
    BOOL,
    BOOLEAN,
    DWORD,
    HANDLE,
    LONG,
    ULONG,
    USHORT,
    WCHAR,
    WORD,
)
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

CREATE_NO_WINDOW = 0x08000000
ERROR_INVALID_STATE = 5023
ERROR_BUFFER_OVERFLOW = 111

WLAN_API_VERSION = 2
WLAN_MAX_NAME_LENGTH = 256
DOT11_SSID_MAX_LENGTH = 32
WLAN_CONNECTION_MODE_PROFILE = 0
DOT11_BSS_TYPE_INFRASTRUCTURE = 1
DOT11_BSS_TYPE_ANY = 3
WLAN_CONNECTION_HIDDEN_NETWORK = 0x00000001

OPC_CURRENT_CONNECTION = 7
OPC_CHANNEL_NUMBER = 8
OPC_RSSI = 0x10000102

STATE_NOT_READY = 0
STATE_CONNECTED = 1
STATE_ADHOC = 2
STATE_DISCONNECTING = 3
STATE_DISCONNECTED = 4
STATE_ASSOCIATING = 5
STATE_DISCOVERING = 6
STATE_AUTHENTICATING = 7

STATE_NAME = {
    STATE_NOT_READY: "尚未就緒",
    STATE_CONNECTED: "已連線",
    STATE_ADHOC: "Ad-hoc",
    STATE_DISCONNECTING: "斷線中",
    STATE_DISCONNECTED: "未連線",
    STATE_ASSOCIATING: "關聯中",
    STATE_DISCOVERING: "掃描中",
    STATE_AUTHENTICATING: "驗證中",
}

STATE_KEY = {
    STATE_NOT_READY: "not_ready",
    STATE_CONNECTED: "connected",
    STATE_ADHOC: "ad_hoc",
    STATE_DISCONNECTING: "disconnecting",
    STATE_DISCONNECTED: "disconnected",
    STATE_ASSOCIATING: "associating",
    STATE_DISCOVERING: "discovering",
    STATE_AUTHENTICATING: "authenticating",
}

PHY_NAME = {
    0: "unknown",
    1: "fhss",
    2: "dsss",
    3: "ir",
    4: "802.11a",
    5: "802.11b",
    6: "802.11g",
    7: "802.11n",
    8: "802.11ac",
    9: "802.11ad",
    10: "802.11ax",
    11: "802.11be",
}

EVENT_LOG = "Microsoft-Windows-WLAN-AutoConfig/Operational"
EVENT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# 8000 connection start, 8001 connection complete, 8003 disconnect,
# 11000 association start, 11001 association success.
EVENT_QUERY = (
    "*[System[(EventID=8000 or EventID=8001 or EventID=8003 "
    "or EventID=11000 or EventID=11001)]]"
)
SESSION_LIMIT = 300
SOURCE_EVENT = "wlan-autoconfig 8003→8001"
SOURCE_NOTIFY = "wlan-notify"
SOURCE_POLL = "輪詢"
WLAN_NOTIFICATION_SOURCE_ACM = 8
ACM_CONNECTION_COMPLETE = 10
ACM_DISCONNECTED = 21

MAX_ADAPTER_NAME_LENGTH = 256
MAX_ADAPTER_DESCRIPTION_LENGTH = 128
MAX_ADAPTER_ADDRESS_LENGTH = 8


class GUID(Structure):
    _fields_ = [
        ("Data1", DWORD),
        ("Data2", WORD),
        ("Data3", WORD),
        ("Data4", c_ubyte * 8),
    ]

    def __str__(self) -> str:
        d4 = bytes(self.Data4)
        return "{%08x-%04x-%04x-%s-%s}" % (
            self.Data1,
            self.Data2,
            self.Data3,
            d4[:2].hex(),
            d4[2:].hex(),
        )


class DOT11_SSID(Structure):
    _fields_ = [
        ("SSIDLength", ULONG),
        ("SSID", c_ubyte * DOT11_SSID_MAX_LENGTH),
    ]


class WLAN_ASSOCIATION_ATTRIBUTES(Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", c_uint),
        ("dot11Bssid", c_ubyte * 6),
        ("dot11PhyType", c_uint),
        ("uDot11PhyIndex", ULONG),
        ("wlanSignalQuality", ULONG),
        ("ulRxRate", ULONG),
        ("ulTxRate", ULONG),
    ]


class WLAN_SECURITY_ATTRIBUTES(Structure):
    _fields_ = [
        ("bSecurityEnabled", BOOL),
        ("bOneXEnabled", BOOL),
        ("dot11AuthAlgorithm", c_uint),
        ("dot11CipherAlgorithm", c_uint),
    ]


class WLAN_CONNECTION_ATTRIBUTES(Structure):
    _fields_ = [
        ("isState", c_uint),
        ("wlanConnectionMode", c_uint),
        ("strProfileName", WCHAR * WLAN_MAX_NAME_LENGTH),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES),
    ]


class WLAN_INTERFACE_INFO(Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", WCHAR * WLAN_MAX_NAME_LENGTH),
        ("isState", c_uint),
    ]


class WLAN_INTERFACE_INFO_LIST(Structure):
    _fields_ = [
        ("dwNumberOfItems", DWORD),
        ("dwIndex", DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


class WLAN_PROFILE_INFO(Structure):
    _fields_ = [
        ("strProfileName", WCHAR * WLAN_MAX_NAME_LENGTH),
        ("dwFlags", DWORD),
    ]


class WLAN_PROFILE_INFO_LIST(Structure):
    _fields_ = [
        ("dwNumberOfItems", DWORD),
        ("dwIndex", DWORD),
        ("ProfileInfo", WLAN_PROFILE_INFO * 1),
    ]


class WLAN_RATE_SET(Structure):
    _fields_ = [
        ("uRateSetLength", ULONG),
        ("usRateSet", USHORT * 126),
    ]


class WLAN_BSS_ENTRY(Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", ULONG),
        ("dot11Bssid", c_ubyte * 6),
        ("dot11BssType", c_uint),
        ("dot11PhyType", c_uint),
        ("lRssi", LONG),
        ("uLinkQuality", ULONG),
        ("bInRegDomain", BOOLEAN),
        ("usBeaconPeriod", USHORT),
        ("ullTimestamp", c_ulonglong),
        ("ullHostTimestamp", c_ulonglong),
        ("usCapabilityInformation", USHORT),
        ("ulChCenterFrequency", ULONG),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", ULONG),
        ("ulIeSize", ULONG),
    ]


class WLAN_BSS_LIST(Structure):
    _fields_ = [
        ("dwTotalSize", DWORD),
        ("dwNumberOfItems", DWORD),
        ("wlanBssEntries", WLAN_BSS_ENTRY * 1),
    ]


class WLAN_CONNECTION_PARAMETERS(Structure):
    _fields_ = [
        ("wlanConnectionMode", c_uint),
        ("strProfile", c_wchar_p),
        ("pDot11Ssid", c_void_p),
        ("pDesiredBssidList", c_void_p),
        ("dot11BssType", c_uint),
        ("dwFlags", DWORD),
    ]


class NDIS_OBJECT_HEADER(Structure):
    _fields_ = [
        ("Type", c_ubyte),
        ("Revision", c_ubyte),
        ("Size", USHORT),
    ]


class DOT11_BSSID_LIST(Structure):
    _fields_ = [
        ("Header", NDIS_OBJECT_HEADER),
        ("uNumOfEntries", ULONG),
        ("uTotalNumOfEntries", ULONG),
        ("BSSIDs", c_ubyte * 6),
    ]


class IP_ADDR_STRING(Structure):
    pass


IP_ADDR_STRING._fields_ = [
    ("Next", POINTER(IP_ADDR_STRING)),
    ("IpAddress", c_char * 16),
    ("IpMask", c_char * 16),
    ("Context", DWORD),
]


class IP_ADAPTER_INFO(Structure):
    pass


IP_ADAPTER_INFO._fields_ = [
    ("Next", POINTER(IP_ADAPTER_INFO)),
    ("ComboIndex", DWORD),
    ("AdapterName", c_char * (MAX_ADAPTER_NAME_LENGTH + 4)),
    ("Description", c_char * (MAX_ADAPTER_DESCRIPTION_LENGTH + 4)),
    ("AddressLength", c_uint),
    ("Address", c_ubyte * MAX_ADAPTER_ADDRESS_LENGTH),
    ("Index", DWORD),
    ("Type", c_uint),
    ("DhcpEnabled", c_uint),
    ("CurrentIpAddress", POINTER(IP_ADDR_STRING)),
    ("IpAddressList", IP_ADDR_STRING),
]


class NET_LUID(Structure):
    _fields_ = [("Value", c_ulonglong)]


class WLAN_NOTIFICATION_DATA(Structure):
    _fields_ = [
        ("NotificationSource", DWORD),
        ("NotificationCode", DWORD),
        ("InterfaceGuid", GUID),
        ("dwDataSize", DWORD),
        ("pData", c_void_p),
    ]


def _bind(dll, name, restype, argtypes):
    fn = getattr(dll, name)
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


if sys.platform == "win32":
    _wlan = WinDLL("wlanapi")
    _ip = WinDLL("iphlpapi")
    WlanOpenHandle = _bind(
        _wlan, "WlanOpenHandle", DWORD, [DWORD, c_void_p, POINTER(DWORD), POINTER(HANDLE)]
    )
    WlanCloseHandle = _bind(_wlan, "WlanCloseHandle", DWORD, [HANDLE, c_void_p])
    WlanEnumInterfaces = _bind(
        _wlan, "WlanEnumInterfaces", DWORD, [HANDLE, c_void_p, POINTER(c_void_p)]
    )
    WlanQueryInterface = _bind(
        _wlan,
        "WlanQueryInterface",
        DWORD,
        [HANDLE, POINTER(GUID), DWORD, c_void_p, POINTER(DWORD), POINTER(c_void_p), c_void_p],
    )
    WlanScan = _bind(
        _wlan, "WlanScan", DWORD, [HANDLE, POINTER(GUID), c_void_p, c_void_p, c_void_p]
    )
    WlanGetNetworkBssList = _bind(
        _wlan,
        "WlanGetNetworkBssList",
        DWORD,
        [HANDLE, POINTER(GUID), c_void_p, c_uint, BOOL, c_void_p, POINTER(c_void_p)],
    )
    WlanGetProfileList = _bind(
        _wlan, "WlanGetProfileList", DWORD, [HANDLE, POINTER(GUID), c_void_p, POINTER(c_void_p)]
    )
    WlanConnect = _bind(
        _wlan,
        "WlanConnect",
        DWORD,
        [HANDLE, POINTER(GUID), POINTER(WLAN_CONNECTION_PARAMETERS), c_void_p],
    )
    WlanDisconnect = _bind(_wlan, "WlanDisconnect", DWORD, [HANDLE, POINTER(GUID), c_void_p])
    WlanFreeMemory = _bind(_wlan, "WlanFreeMemory", None, [c_void_p])
    GetAdaptersInfo = _bind(_ip, "GetAdaptersInfo", DWORD, [c_void_p, POINTER(ULONG)])
    ConvertInterfaceGuidToLuid = _bind(
        _ip, "ConvertInterfaceGuidToLuid", DWORD, [POINTER(GUID), POINTER(NET_LUID)]
    )
    ConvertInterfaceLuidToAlias = _bind(
        _ip, "ConvertInterfaceLuidToAlias", DWORD, [POINTER(NET_LUID), ctypes.c_wchar_p, ctypes.c_size_t]
    )
    WlanRegisterNotification = _bind(
        _wlan,
        "WlanRegisterNotification",
        DWORD,
        [HANDLE, DWORD, BOOL, c_void_p, c_void_p, c_void_p, POINTER(DWORD)],
    )


def _say(message: str) -> None:
    if sys.stdout is not None:
        print(message)


def _utf8_stdio() -> None:
    """Redirected output on zh-TW Windows defaults to cp950; emoji or U+FFFD SSIDs make print fail."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def _check(ret: int, what: str) -> None:
    if ret != 0:
        err = WinError(ret)
        raise OSError(ret, f"{what}失敗: {err.strerror}")


def mac_text(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def mac_present(text: str) -> bool:
    return bool(text) and text.upper() != "00:00:00:00:00:00"


def parse_mac(text: str) -> bytes:
    cleaned = text.strip().replace("-", ":").replace(".", "")
    parts = cleaned.split(":") if ":" in cleaned else [cleaned[i:i + 2] for i in range(0, len(cleaned), 2)]
    if len(parts) != 6:
        raise ValueError(f"MAC 格式須為 AA:BB:CC:DD:EE:FF，收到 {text!r}")
    try:
        return bytes(int(p, 16) for p in parts)
    except ValueError as exc:
        raise ValueError(f"MAC 格式須為 AA:BB:CC:DD:EE:FF，收到 {text!r}") from exc


def clone_guid(src: GUID) -> GUID:
    dst = GUID()
    memmove(byref(dst), byref(src), sizeof(GUID))
    return dst


def quality_to_dbm(quality: int) -> int:
    """Approximate dBm for Windows signal quality 0-100. wlan_intf_opcode_rssi is the real RSSI."""
    if quality <= 0:
        return -100
    if quality >= 100:
        return -50
    return quality // 2 - 100


def prefer_live_rssi(
    opcode: int | None,
    quality: int | None,
    held: tuple | None,
    now: float,
) -> tuple[int | None, str, tuple | None]:
    """If the driver RSSI stalls while link quality has changed, derive dBm from quality instead."""
    if opcode is None:
        dbm = quality_to_dbm(quality) if quality is not None else None
        return dbm, "signal-quality", None
    if held is None or held[0] != opcode:
        return opcode, "wlan_intf_opcode_rssi", (opcode, quality, now)
    _opcode, base_quality, changed_at = held
    if (
        quality is not None
        and base_quality is not None
        and abs(quality - base_quality) >= 8
        and now - changed_at >= 2
    ):
        return quality_to_dbm(quality), "signal-quality", held
    return opcode, "wlan_intf_opcode_rssi", held


def format_seconds(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    if seconds < 0:
        seconds = 0
    if seconds < 60:
        return f"{seconds:.3f} 秒"
    total = int(round(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{seconds:.1f} 秒（{hours:02d}:{minutes:02d}:{secs:02d}）"


def local_stamp(when: datetime | None) -> str:
    if when is None:
        return "—"
    return when.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def local_stamp_ms(when: datetime | None) -> str:
    if when is None:
        return "—"
    return when.astimezone().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def format_gap(seconds: float | None) -> str:
    """Reconnection gap. Keeps milliseconds even beyond 60 seconds."""
    if seconds is None:
        return "—"
    if seconds < 0:
        seconds = 0
    return f"{seconds:.3f} 秒（{int(round(seconds * 1000))} ms）"


@dataclass
class AdapterAddr:
    name: str
    mac: str
    ipv4: list[str] = field(default_factory=list)


@dataclass
class Iface:
    guid: GUID
    guid_str: str
    description: str
    state: int
    alias: str
    sta_mac: str
    ipv4: list[str]


@dataclass
class Link:
    alias: str
    description: str
    guid_str: str
    sta_mac: str
    state: int
    ssid: str = ""
    profile: str = ""
    ap_mac: str = ""
    signal_percent: int | None = None
    rssi_dbm: int | None = None
    rssi_source: str = ""
    channel: int | None = None
    freq_mhz: int | None = None
    phy: str = ""
    rx_mbps: float | None = None
    tx_mbps: float | None = None
    ipv4: list[str] = field(default_factory=list)
    connect_sec: float | None = None
    assoc_sec: float | None = None
    uptime_sec: float | None = None
    connected_at: datetime | None = None
    disconnected_at: datetime | None = None
    measure_sec: float | None = None
    ipv4_sec: float | None = None
    connect_source: str = ""

    def to_json(self) -> dict:
        return {
            "interface": self.alias,
            "description": self.description,
            "interface_guid": self.guid_str,
            "sta_mac": self.sta_mac,
            "state": STATE_KEY.get(self.state, str(self.state)),
            "ssid": self.ssid or None,
            "profile": self.profile or None,
            "ap_mac": self.ap_mac or None,
            "signal_percent": self.signal_percent,
            "rssi_dbm": self.rssi_dbm,
            "rssi_source": self.rssi_source or None,
            "channel": self.channel,
            "freq_mhz": self.freq_mhz,
            "phy": self.phy or None,
            "rx_mbps": self.rx_mbps,
            "tx_mbps": self.tx_mbps,
            "ipv4": self.ipv4,
            "connect_sec": self.connect_sec,
            "assoc_sec": self.assoc_sec,
            "uptime_sec": self.uptime_sec,
            "connected_at": self.connected_at.astimezone().isoformat() if self.connected_at else None,
            "disconnected_at": self.disconnected_at.astimezone().isoformat() if self.disconnected_at else None,
            "measure_sec": self.measure_sec,
            "ipv4_sec": self.ipv4_sec,
            "connect_source": self.connect_source or None,
        }


@dataclass
class Session:
    ssid: str = ""
    profile: str = ""
    phy: str = ""
    start: datetime | None = None
    assoc_start: datetime | None = None
    assoc_done: datetime | None = None
    connected: datetime | None = None
    disconnected: datetime | None = None

    @property
    def connect_sec(self) -> float | None:
        if self.start and self.connected:
            return (self.connected - self.start).total_seconds()
        return None

    @property
    def assoc_sec(self) -> float | None:
        if self.assoc_start and self.assoc_done:
            return (self.assoc_done - self.assoc_start).total_seconds()
        return None

    def uptime_sec(self, now: datetime) -> float | None:
        if self.connected is None:
            return None
        end = self.disconnected or now
        return (end - self.connected).total_seconds()


class Wlan:
    def __init__(self) -> None:
        self.handle = HANDLE()
        negotiated = DWORD()
        _check(
            WlanOpenHandle(WLAN_API_VERSION, None, byref(negotiated), byref(self.handle)),
            "WlanOpenHandle ",
        )

    def close(self) -> None:
        if self.handle:
            WlanCloseHandle(self.handle, None)
            self.handle = HANDLE()

    def __enter__(self) -> "Wlan":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def interfaces(self) -> list[Iface]:
        raw = c_void_p()
        _check(WlanEnumInterfaces(self.handle, None, byref(raw)), "WlanEnumInterfaces ")
        try:
            listing = cast(raw, POINTER(WLAN_INTERFACE_INFO_LIST)).contents
            base = addressof(listing.InterfaceInfo)
            found: list[Iface] = []
            adapters = _adapter_table()
            for index in range(listing.dwNumberOfItems):
                info = cast(
                    base + index * sizeof(WLAN_INTERFACE_INFO),
                    POINTER(WLAN_INTERFACE_INFO),
                ).contents
                guid = clone_guid(info.InterfaceGuid)
                guid_str = str(guid)
                adapter = _match_adapter(adapters, guid_str)
                found.append(
                    Iface(
                        guid=guid,
                        guid_str=guid_str,
                        description=info.strInterfaceDescription,
                        state=int(info.isState),
                        alias=_interface_alias(guid) or info.strInterfaceDescription,
                        sta_mac=adapter.mac if adapter else "",
                        ipv4=list(adapter.ipv4) if adapter else [],
                    )
                )
            return found
        finally:
            WlanFreeMemory(raw)

    def profiles(self, iface: Iface) -> list[str]:
        raw = c_void_p()
        _check(
            WlanGetProfileList(self.handle, byref(iface.guid), None, byref(raw)),
            "WlanGetProfileList ",
        )
        try:
            listing = cast(raw, POINTER(WLAN_PROFILE_INFO_LIST)).contents
            base = addressof(listing.ProfileInfo)
            names = []
            for index in range(listing.dwNumberOfItems):
                info = cast(
                    base + index * sizeof(WLAN_PROFILE_INFO),
                    POINTER(WLAN_PROFILE_INFO),
                ).contents
                names.append(info.strProfileName)
            return names
        finally:
            WlanFreeMemory(raw)

    def query(self, iface: Iface, opcode: int):
        size = DWORD()
        data = c_void_p()
        ret = WlanQueryInterface(
            self.handle,
            byref(iface.guid),
            DWORD(opcode),
            None,
            byref(size),
            byref(data),
            None,
        )
        if ret == ERROR_INVALID_STATE:
            return None, 0
        _check(ret, f"WlanQueryInterface opcode={opcode:#x} ")
        return data, int(size.value)

    def connection(self, iface: Iface) -> dict | None:
        data, size = self.query(iface, OPC_CURRENT_CONNECTION)
        if not data:
            return None
        try:
            if size < sizeof(WLAN_CONNECTION_ATTRIBUTES):
                raise OSError(
                    0,
                    f"WLAN_CONNECTION_ATTRIBUTES 長度異常: 回傳 {size}，結構 {sizeof(WLAN_CONNECTION_ATTRIBUTES)}",
                )
            attrs = cast(data, POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
            assoc = attrs.wlanAssociationAttributes
            ssid_len = int(assoc.dot11Ssid.SSIDLength)
            if not 0 <= ssid_len <= DOT11_SSID_MAX_LENGTH:
                raise OSError(0, f"SSID 長度異常: {ssid_len}")
            ssid_raw = bytes(assoc.dot11Ssid.SSID[:ssid_len])
            return {
                "state": int(attrs.isState),
                "profile": attrs.strProfileName,
                "ssid": ssid_raw.decode("utf-8", "replace"),
                "ap_mac": mac_text(bytes(assoc.dot11Bssid)),
                "phy": PHY_NAME.get(int(assoc.dot11PhyType), str(int(assoc.dot11PhyType))),
                "signal_percent": int(assoc.wlanSignalQuality),
                "rx_mbps": int(assoc.ulRxRate) / 1000.0,
                "tx_mbps": int(assoc.ulTxRate) / 1000.0,
            }
        finally:
            WlanFreeMemory(data)

    def rssi(self, iface: Iface) -> int | None:
        data, size = self.query(iface, OPC_RSSI)
        if not data or size < sizeof(LONG):
            if data:
                WlanFreeMemory(data)
            return None
        try:
            return int(cast(data, POINTER(LONG)).contents.value)
        finally:
            WlanFreeMemory(data)

    def channel(self, iface: Iface) -> int | None:
        data, size = self.query(iface, OPC_CHANNEL_NUMBER)
        if not data or size < sizeof(ULONG):
            if data:
                WlanFreeMemory(data)
            return None
        try:
            value = int(cast(data, POINTER(ULONG)).contents.value)
            return value or None
        finally:
            WlanFreeMemory(data)

    def bss_cache(self, iface: Iface) -> list[dict]:
        raw = c_void_p()
        ret = WlanGetNetworkBssList(
            self.handle,
            byref(iface.guid),
            None,
            DOT11_BSS_TYPE_ANY,
            False,
            None,
            byref(raw),
        )
        if ret != 0 or not raw:
            return []
        try:
            return _walk_bss(raw)
        except (OSError, ValueError, OverflowError):
            return []
        finally:
            WlanFreeMemory(raw)

    def scan(self, iface: Iface) -> None:
        _check(WlanScan(self.handle, byref(iface.guid), None, None, None), "WlanScan ")

    def connect(self, iface: Iface, profile: str, bssid: bytes | None, hidden: bool) -> None:
        params = WLAN_CONNECTION_PARAMETERS()
        params.wlanConnectionMode = WLAN_CONNECTION_MODE_PROFILE
        params.strProfile = profile
        params.dot11BssType = DOT11_BSS_TYPE_INFRASTRUCTURE
        params.dwFlags = WLAN_CONNECTION_HIDDEN_NETWORK if hidden else 0
        bssid_list = None
        if bssid is not None:
            bssid_list = DOT11_BSSID_LIST()
            bssid_list.Header.Type = 0x80
            bssid_list.Header.Revision = 1
            bssid_list.Header.Size = sizeof(DOT11_BSSID_LIST)
            bssid_list.uNumOfEntries = 1
            bssid_list.uTotalNumOfEntries = 1
            bssid_list.BSSIDs = (c_ubyte * 6)(*bssid)
            params.pDesiredBssidList = cast(byref(bssid_list), c_void_p)
        _check(
            WlanConnect(self.handle, byref(iface.guid), byref(params), None),
            f"WlanConnect {profile} ",
        )

    def disconnect(self, iface: Iface) -> None:
        _check(WlanDisconnect(self.handle, byref(iface.guid), None), "WlanDisconnect ")


def _adapter_table() -> list[AdapterAddr]:
    needed = ULONG(0)
    ret = GetAdaptersInfo(None, byref(needed))
    if ret != ERROR_BUFFER_OVERFLOW or needed.value == 0:
        return []
    buf = create_string_buffer(needed.value)
    ret = GetAdaptersInfo(buf, byref(needed))
    if ret != 0:
        return []
    entry = cast(buf, POINTER(IP_ADAPTER_INFO))
    found = []
    while entry:
        info = entry.contents
        mac = ""
        if 0 < info.AddressLength <= MAX_ADAPTER_ADDRESS_LENGTH:
            mac = mac_text(bytes(info.Address[: info.AddressLength]))
        ips = []
        addr = info.IpAddressList
        while True:
            ip = addr.IpAddress.decode("ascii", "replace").strip("\x00")
            if ip and ip != "0.0.0.0":
                ips.append(ip)
            if not addr.Next:
                break
            addr = addr.Next.contents
        found.append(
            AdapterAddr(
                name=info.AdapterName.decode("ascii", "replace").strip("\x00"),
                mac=mac,
                ipv4=ips,
            )
        )
        if not info.Next:
            break
        entry = info.Next
    return found


def _match_adapter(adapters: list[AdapterAddr], guid_str: str) -> AdapterAddr | None:
    target = guid_str.strip("{}").lower()
    for adapter in adapters:
        if target in adapter.name.lower():
            return adapter
    return None


def _interface_alias(guid: GUID) -> str:
    luid = NET_LUID()
    if ConvertInterfaceGuidToLuid(byref(guid), byref(luid)) != 0:
        return ""
    # NDIS_IF_MAX_STRING_SIZE + 1
    name = create_unicode_buffer(257)
    if ConvertInterfaceLuidToAlias(byref(luid), name, len(name)) != 0:
        return ""
    return name.value


def _ssid_of(entry: WLAN_BSS_ENTRY) -> str:
    length = int(entry.dot11Ssid.SSIDLength)
    if not 0 <= length <= DOT11_SSID_MAX_LENGTH:
        return ""
    return bytes(entry.dot11Ssid.SSID[:length]).decode("utf-8", "replace")


def _walk_bss(raw: c_void_p) -> list[dict]:
    listing = cast(raw, POINTER(WLAN_BSS_LIST)).contents
    count = int(listing.dwNumberOfItems)
    total = int(listing.dwTotalSize)
    if count <= 0 or count > 1000 or total < sizeof(WLAN_BSS_LIST):
        return []
    blob = raw.value
    end = blob + total
    ptr = addressof(listing.wlanBssEntries)
    fixed = sizeof(WLAN_BSS_ENTRY)
    # Entries form a contiguous fixed-size array; ulIeOffset is relative to each entry and
    # the IEs live after the array. Always step by sizeof(WLAN_BSS_ENTRY), never by ulIeOffset.
    rows = []
    for _ in range(count):
        if ptr < blob or ptr + fixed > end:
            break
        entry = cast(ptr, POINTER(WLAN_BSS_ENTRY)).contents
        ap_mac = mac_text(bytes(entry.dot11Bssid))
        freq_khz = int(entry.ulChCenterFrequency)
        if mac_present(ap_mac):
            rows.append(
                {
                    "ssid": _ssid_of(entry),
                    "ap_mac": ap_mac,
                    "rssi_dbm": int(entry.lRssi),
                    "signal_percent": int(entry.uLinkQuality),
                    "freq_mhz": freq_khz / 1000.0 if freq_khz else None,
                    "phy": PHY_NAME.get(int(entry.dot11PhyType), str(int(entry.dot11PhyType))),
                }
            )
        ptr += fixed
    return rows


def _parse_event_time(text: str) -> datetime:
    raw = text.strip().replace("Z", "+00:00")
    if "." not in raw:
        return datetime.fromisoformat(raw)
    head, frac = raw.split(".", 1)
    digits = []
    rest = ""
    for index, ch in enumerate(frac):
        if ch.isdigit():
            digits.append(ch)
        else:
            rest = frac[index:]
            break
    micro = ("".join(digits) + "000000")[:6]
    return datetime.fromisoformat(f"{head}.{micro}{rest}")


def load_sessions(interface_guid: str, limit: int = 80) -> list[Session]:
    try:
        raw = subprocess.check_output(
            [
                "wevtutil",
                "qe",
                EVENT_LOG,
                f"/q:{EVENT_QUERY}",
                f"/c:{limit}",
                "/rd:true",
                "/f:xml",
            ],
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.CalledProcessError):
        return []
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8", "replace")
    text = text.replace("<?xml version=\"1.0\"?>", "")
    if "<Event" not in text:
        return []
    try:
        root = ET.fromstring(f"<Events>{text}</Events>")
    except ET.ParseError:
        return []

    events = []
    target = interface_guid.lower()
    for node in root.findall("e:Event", EVENT_NS):
        event_id = node.find("e:System/e:EventID", EVENT_NS)
        created = node.find("e:System/e:TimeCreated", EVENT_NS)
        if event_id is None or created is None or not event_id.text:
            continue
        data = {}
        for item in node.findall("e:EventData/e:Data", EVENT_NS):
            data[item.attrib.get("Name", "")] = item.text or ""
        guid = (data.get("InterfaceGuid") or data.get("DeviceGuid") or "").lower()
        if guid and guid != target:
            continue
        events.append(
            {
                "id": int(event_id.text),
                "time": _parse_event_time(created.attrib["SystemTime"]),
                "ssid": data.get("SSID", ""),
                "profile": data.get("ProfileName", ""),
                "phy": data.get("PHYType", ""),
            }
        )
    events.sort(key=lambda item: item["time"])
    return sessions_from_events(events)


def sessions_from_events(events: list[dict]) -> list[Session]:
    """Group WLAN events into sessions. A new connection start closes the previous session if it has no disconnect time."""
    sessions: list[Session] = []
    current: Session | None = None
    for item in events:
        event_id = item["id"]
        if event_id == 8000:
            if current is not None and current.connected is not None and current.disconnected is None:
                current.disconnected = item["time"]
            current = Session(
                ssid=item["ssid"],
                profile=item["profile"],
                start=item["time"],
            )
            sessions.append(current)
            continue
        if current is None:
            continue
        if event_id == 11000 and current.connected is None and current.disconnected is None:
            current.assoc_start = item["time"]
            current.ssid = current.ssid or item["ssid"]
        elif event_id == 11001 and current.disconnected is None:
            current.assoc_done = item["time"]
            current.ssid = current.ssid or item["ssid"]
        elif event_id == 8001 and current.disconnected is None:
            current.connected = item["time"]
            current.ssid = item["ssid"] or current.ssid
            current.profile = item["profile"] or current.profile
            current.phy = item["phy"] or current.phy
        elif event_id == 8003 and current.disconnected is None:
            current.disconnected = item["time"]
    return sessions


def _matching_session(sessions: list[Session], ssid: str) -> Session | None:
    if not sessions:
        return None
    if ssid:
        for session in reversed(sessions):
            if session.ssid == ssid and session.connected and session.disconnected is None:
                return session
        return None
    for session in reversed(sessions):
        if session.connected:
            return session
    return sessions[-1]


@dataclass
class ReconnectGap:
    ssid: str
    down_at: datetime
    up_at: datetime
    gap_sec: float
    source: str
    iface_key: str = ""


def _session_order(session: Session) -> datetime:
    when = session.start or session.connected or session.assoc_start or session.disconnected
    if when is None:
        return datetime.max.replace(tzinfo=timezone.utc)
    return when


def same_ssid_gaps(sessions: list[Session], source: str = SOURCE_EVENT) -> list[ReconnectGap]:
    """A gap counts only when the next successful connection after a disconnect is to the same SSID."""
    ordered = sorted(sessions, key=_session_order)
    rows: list[ReconnectGap] = []
    for index, session in enumerate(ordered):
        if not session.ssid or session.disconnected is None:
            continue
        nxt = None
        for later in ordered[index + 1:]:
            if later.connected is not None:
                nxt = later
                break
        if nxt is None or nxt.ssid != session.ssid:
            continue
        gap = (nxt.connected - session.disconnected).total_seconds()
        if gap < 0:
            continue
        rows.append(
            ReconnectGap(
                ssid=session.ssid,
                down_at=session.disconnected,
                up_at=nxt.connected,
                gap_sec=gap,
                source=source,
            )
        )
    return rows


def merge_gaps(
    history: list[ReconnectGap],
    live: list[ReconnectGap],
    window: float = 1.5,
) -> list[ReconnectGap]:
    """When event history and live timing both cover the same disconnect, keep the event history row."""
    kept = list(history)
    for item in live:
        duplicate = False
        for row in kept:
            if row.ssid != item.ssid:
                continue
            if abs((row.down_at - item.down_at).total_seconds()) <= window:
                duplicate = True
                break
        if not duplicate:
            kept.append(item)
    kept.sort(key=lambda row: row.down_at)
    return kept


def write_reconnect_report(path: str, gaps: list[ReconnectGap]) -> int:
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["SSID", "斷線時間", "再連上時間", "間隔秒", "間隔毫秒", "來源"])
        for gap in gaps:
            writer.writerow([
                gap.ssid,
                local_stamp_ms(gap.down_at),
                local_stamp_ms(gap.up_at),
                f"{gap.gap_sec:.3f}",
                int(round(gap.gap_sec * 1000)),
                gap.source,
            ])
    return len(gaps)


class ReconnectWatch:
    """Track the gap from disconnect to reconnecting to the same SSID, per interface."""

    def __init__(self, source: str) -> None:
        self.source = source
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[str, float, datetime]] = {}
        self._last: dict[str, str] = {}
        self._rows: list[ReconnectGap] = []

    def remember(self, key: str, ssid: str) -> None:
        if not ssid:
            return
        with self._lock:
            self._last[key] = ssid

    def down(self, key: str, ssid: str) -> None:
        now_mono = time.perf_counter()
        now = datetime.now(timezone.utc)
        with self._lock:
            name = ssid or self._last.get(key, "")
            if not name or key in self._pending:
                return
            self._pending[key] = (name, now_mono, now)

    def up(self, key: str, ssid: str, success: bool) -> None:
        now_mono = time.perf_counter()
        now = datetime.now(timezone.utc)
        with self._lock:
            name = ssid or self._last.get(key, "")
            if name:
                self._last[key] = name
            if not success:
                return
            pending = self._pending.pop(key, None)
            if pending is None or not name or pending[0] != name:
                return
            gap = now_mono - pending[1]
            if gap < 0:
                return
            self._rows.append(
                ReconnectGap(
                    ssid=name,
                    down_at=pending[2],
                    up_at=now,
                    gap_sec=gap,
                    source=self.source,
                    iface_key=key,
                )
            )
            if len(self._rows) > 200:
                del self._rows[:-200]

    def observe(self, key: str, state: int, ssid: str) -> None:
        if state == STATE_CONNECTED:
            if ssid:
                self.up(key, ssid, True)
            return
        self.down(key, "")

    def rows(self, key: str | None = None) -> list[ReconnectGap]:
        with self._lock:
            if key is None:
                return list(self._rows)
            wanted = key.lower()
            return [row for row in self._rows if row.iface_key.lower() == wanted]


def _notification_ssid(data: WLAN_NOTIFICATION_DATA) -> tuple[str, int | None]:
    """WLAN_CONNECTION_NOTIFICATION_DATA head: mode 4 + profile 512 bytes, SSID at offset 516."""
    size = int(data.dwDataSize)
    base = int(data.pData or 0)
    if base == 0 or size < 520:
        return "", None
    length = int(ULONG.from_address(base + 516).value)
    length = max(0, min(length, DOT11_SSID_MAX_LENGTH, size - 520))
    raw = ctypes.string_at(base + 520, length)
    reason = None
    if size >= 564:
        reason = int(DWORD.from_address(base + 560).value)
    return raw.decode("utf-8", "replace"), reason


def _apply_session(link: Link, session: Session | None, now: datetime) -> None:
    if session is None:
        return
    link.connect_sec = session.connect_sec
    link.assoc_sec = session.assoc_sec
    link.connected_at = session.connected
    link.disconnected_at = session.disconnected
    link.uptime_sec = session.uptime_sec(now)
    if session.connect_sec is not None:
        link.connect_source = "wlan-autoconfig 8000→8001"
    link.phy = link.phy or session.phy
    link.ssid = link.ssid or session.ssid
    link.profile = link.profile or session.profile


def read_link(wlan: Wlan, iface: Iface, sessions: list[Session] | None = None) -> Link:
    fresh = next((item for item in wlan.interfaces() if item.guid_str == iface.guid_str), iface)
    link = Link(
        alias=fresh.alias,
        description=fresh.description,
        guid_str=fresh.guid_str,
        sta_mac=fresh.sta_mac,
        state=fresh.state,
        ipv4=list(fresh.ipv4),
    )
    current = wlan.connection(fresh)
    if current and current["state"] == STATE_CONNECTED:
        link.state = STATE_CONNECTED
        link.ssid = current["ssid"]
        link.profile = current["profile"]
        link.ap_mac = current["ap_mac"]
        link.phy = current["phy"]
        link.signal_percent = current["signal_percent"]
        link.rx_mbps = current["rx_mbps"]
        link.tx_mbps = current["tx_mbps"]
        rssi = wlan.rssi(fresh)
        if rssi is not None:
            link.rssi_dbm = rssi
            link.rssi_source = "wlan_intf_opcode_rssi"
        elif link.signal_percent is not None:
            link.rssi_dbm = quality_to_dbm(link.signal_percent)
            link.rssi_source = "signal-quality"
        link.channel = wlan.channel(fresh)
        if link.channel:
            link.freq_mhz = _channel_to_freq(link.channel)
    if link.state == STATE_CONNECTED:
        if sessions is None:
            sessions = load_sessions(fresh.guid_str)
        _apply_session(link, _matching_session(sessions, link.ssid), datetime.now(timezone.utc))
    return link


def wait_until(wlan: Wlan, iface: Iface, predicate, timeout: float, interval: float = 0.05) -> Link:
    deadline = time.perf_counter() + timeout
    last = read_link(wlan, iface, sessions=[])
    while time.perf_counter() < deadline:
        last = read_link(wlan, iface, sessions=[])
        if predicate(last):
            return last
        time.sleep(interval)
    return last


def connect_profile(
    wlan: Wlan,
    iface: Iface,
    profile: str,
    timeout: float,
    reconnect: bool,
    bssid: bytes | None,
    hidden: bool,
    wait_ip: bool,
) -> Link:
    names = wlan.profiles(iface)
    if profile not in names:
        known = "、".join(names) if names else "（沒有設定檔）"
        raise OSError(0, f"找不到 WLAN 設定檔 {profile!r}。目前有: {known}")
    if reconnect:
        _say(f"先斷線，再連線到設定檔 {profile}")
        wlan.disconnect(iface)
        wait_until(
            wlan,
            iface,
            lambda link: link.state in (STATE_DISCONNECTED, STATE_NOT_READY),
            timeout=10,
        )
    else:
        current = read_link(wlan, iface, sessions=[])
        if current.state == STATE_CONNECTED and (current.profile == profile or current.ssid == profile):
            _say(f"已經連在 {current.ssid or profile}。要重測連線時間請加 --reconnect。")
            sessions = load_sessions(iface.guid_str)
            return read_link(wlan, iface, sessions)

    _say(f"開始連線: {profile}")
    started = time.perf_counter()
    wlan.connect(iface, profile, bssid, hidden)
    link = wait_until(
        wlan,
        iface,
        lambda item: item.state == STATE_CONNECTED and mac_present(item.ap_mac),
        timeout,
    )
    link.measure_sec = time.perf_counter() - started
    if link.state != STATE_CONNECTED:
        raise TimeoutError(
            f"{timeout:.0f} 秒內沒有連上 {profile}，最後狀態是{STATE_NAME.get(link.state, link.state)}"
        )
    if wait_ip:
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            ips = [
                ip
                for ip in _refresh_ipv4(iface)
                if ip and not ip.startswith("169.254.")
            ]
            if ips:
                link.ipv4 = ips
                link.ipv4_sec = time.perf_counter() - started
                break
            time.sleep(0.1)
    _fill_events_after_connect(wlan, iface, link)
    return link


def _refresh_ipv4(iface: Iface) -> list[str]:
    adapter = _match_adapter(_adapter_table(), iface.guid_str)
    return list(adapter.ipv4) if adapter else []


def _fill_events_after_connect(wlan: Wlan, iface: Iface, link: Link) -> None:
    deadline = time.perf_counter() + 3
    while True:
        sessions = load_sessions(iface.guid_str)
        session = _matching_session(sessions, link.ssid)
        if (session and session.connect_sec is not None) or time.perf_counter() >= deadline:
            measure = link.measure_sec
            ipv4_sec = link.ipv4_sec
            ipv4 = list(link.ipv4)
            refreshed = read_link(wlan, iface, sessions)
            refreshed.measure_sec = measure
            refreshed.ipv4_sec = ipv4_sec
            refreshed.ipv4 = ipv4 or refreshed.ipv4
            link.__dict__.update(refreshed.__dict__)
            return
        time.sleep(0.3)


def print_link(link: Link, sessions: list[Session]) -> None:
    print(f"介面       : {link.alias} ({link.description})")
    print(f"STA MAC    : {link.sta_mac or '—'}")
    print(f"狀態       : {STATE_NAME.get(link.state, link.state)}")
    if link.state == STATE_CONNECTED:
        signal = "—"
        if link.rssi_dbm is not None and link.signal_percent is not None:
            signal = f"{link.rssi_dbm} dBm（{link.signal_percent}%）"
        elif link.rssi_dbm is not None:
            signal = f"{link.rssi_dbm} dBm"
        elif link.signal_percent is not None:
            signal = f"{link.signal_percent}%"
        channel = "—"
        if link.channel is not None and link.freq_mhz is not None:
            channel = f"{link.channel}（{link.freq_mhz} MHz）"
        elif link.channel is not None:
            channel = str(link.channel)
        elif link.freq_mhz is not None:
            channel = f"{link.freq_mhz} MHz"
        rates = "—"
        if link.tx_mbps is not None and link.rx_mbps is not None:
            rates = f"TX {link.tx_mbps:.0f} Mbps / RX {link.rx_mbps:.0f} Mbps"
        print(f"SSID       : {link.ssid or '—'}")
        print(f"設定檔     : {link.profile or '—'}")
        print(f"AP MAC     : {link.ap_mac or '—'}")
        print(f"訊號強度   : {signal}")
        print(f"頻道       : {channel}")
        print(f"PHY        : {link.phy or '—'}")
        print(f"速率       : {rates}")
        print(f"IPv4       : {', '.join(link.ipv4) if link.ipv4 else '—'}")
        print(f"連線時間   : {format_seconds(link.connect_sec)}")
        if link.connect_source:
            print(f"             （{link.connect_source}）")
        print(f"關聯耗時   : {format_seconds(link.assoc_sec)}")
        if link.measure_sec is not None:
            print(f"程式計時   : {format_seconds(link.measure_sec)}（WlanConnect → 已連線）")
        if link.ipv4_sec is not None:
            print(f"取得 IPv4  : {format_seconds(link.ipv4_sec)}（從 WlanConnect 起算）")
        if link.connected_at:
            print(f"連上時間   : {local_stamp(link.connected_at)}")
        print(f"已連線     : {format_seconds(link.uptime_sec)}")
        return

    print("目前未連上 AP，所以沒有這一筆的 AP MAC 與 RSSI。")
    latest = _matching_session(sessions, "")
    if latest is None or latest.connected is None:
        print("事件紀錄裡也沒有上一筆成功連線。")
        return
    print("上一筆連線 :")
    print(f"  SSID     : {latest.ssid or '—'}")
    print(f"  連上時間 : {local_stamp(latest.connected)}")
    print(f"  斷線時間 : {local_stamp(latest.disconnected)}")
    print(f"  連線時間 : {format_seconds(latest.connect_sec)}（事件 8000 → 8001）")
    print(f"  關聯耗時 : {format_seconds(latest.assoc_sec)}（事件 11000 → 11001）")
    print(f"  維持時間 : {format_seconds(latest.uptime_sec(datetime.now(timezone.utc)))}")
    print("  AP MAC   : 事件紀錄沒有 BSSID，要在連線當下查。")


def print_watch_header() -> None:
    print(
        f"{'時間':<19}  {'狀態':<6}  {'SSID':<24}  {'AP MAC':<17}  "
        f"{'RSSI':>7}  {'訊號':>5}  {'已連線':>10}"
    )


def print_watch_row(link: Link) -> None:
    now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    rssi = f"{link.rssi_dbm}dBm" if link.rssi_dbm is not None else "—"
    quality = f"{link.signal_percent}%" if link.signal_percent is not None else "—"
    uptime = format_seconds(link.uptime_sec) if link.state == STATE_CONNECTED else "—"
    print(
        f"{now:<19}  {STATE_NAME.get(link.state, '?'):<6}  {(link.ssid or '—'):<24}  "
        f"{(link.ap_mac or '—'):<17}  {rssi:>7}  {quality:>5}  {uptime:>10}"
    )


def pick_interface(ifaces: list[Iface], wanted: str | None) -> Iface:
    if not ifaces:
        raise OSError(0, "找不到 Wi-Fi 介面")
    if not wanted:
        return ifaces[0]
    key = wanted.lower()
    for iface in ifaces:
        if key in {
            iface.alias.lower(),
            iface.description.lower(),
            iface.guid_str.lower(),
            str(ifaces.index(iface)),
        }:
            return iface
    names = "、".join(iface.alias for iface in ifaces)
    raise OSError(0, f"找不到介面 {wanted!r}。目前有: {names}")


def scan_and_print(wlan: Wlan, iface: Iface, as_json: bool) -> int:
    print(f"掃描 {iface.alias} ...")
    wlan.scan(iface)
    time.sleep(2.5)
    rows = wlan.bss_cache(iface)
    rows.sort(key=lambda row: row["rssi_dbm"], reverse=True)
    if as_json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("掃描快取是空的。")
        return 1
    print(f"{'SSID':<32}  {'AP MAC':<17}  {'RSSI':>7}  {'訊號':>5}  {'MHz':>7}  PHY")
    for row in rows:
        freq = f"{row['freq_mhz']:.0f}" if row["freq_mhz"] else "—"
        print(
            f"{(row['ssid'] or '(hidden)'):<32}  {row['ap_mac']:<17}  "
            f"{row['rssi_dbm']:>4}dBm  {row['signal_percent']:>4}%  {freq:>7}  {row['phy']}"
        )
    return 0


def _run(args: list[str], timeout: float = 12) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _stdout(args: list[str], timeout: float = 12) -> str:
    done = _run(args, timeout)
    if done is None:
        return ""
    return done.stdout or ""


def _dbm_to_percent(dbm: int) -> int:
    return max(0, min(100, (dbm + 100) * 2))


def _freq_to_channel(freq_mhz: int) -> int | None:
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5180 <= freq_mhz <= 5885:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return None


def _phy_from_text(text: str) -> str:
    lowered = text.lower()
    if re.search(r"\b(eht|802\.11be|11be)\b", lowered):
        return "802.11be"
    if re.search(r"\b(he|802\.11ax|11ax)\b", lowered):
        return "802.11ax"
    if re.search(r"\b(vht|802\.11ac|11ac)\b", lowered):
        return "802.11ac"
    if re.search(r"\b(ht|802\.11n|11n)\b", lowered):
        return "802.11n"
    return ""


def _split_nmcli(line: str) -> list[str]:
    fields: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in line.rstrip("\n"):
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    fields.append("".join(buf))
    return fields


def _blank_iface(name: str, mac: str, description: str) -> Iface:
    return Iface(
        guid=GUID(),
        guid_str=name,
        description=description,
        state=STATE_DISCONNECTED,
        alias=name,
        sta_mac=mac_text(parse_mac(mac)) if mac else "",
        ipv4=[],
    )


class WindowsBackend:
    def __init__(self) -> None:
        self.wlan = Wlan()
        self._watch = ReconnectWatch(SOURCE_NOTIFY)
        self._callback = None
        self._alive = True
        self._notify_ok = False
        self._notify_error = ""
        self._rssi_hold: dict[str, tuple] = {}
        self._register_notifications()

    def close(self) -> None:
        self._alive = False
        self._unregister_notifications()
        self.wlan.close()

    def _register_notifications(self) -> None:
        if sizeof(c_void_p) != 8 or sizeof(WLAN_NOTIFICATION_DATA) != 40:
            self._notify_error = (
                f"WLAN_NOTIFICATION_DATA 大小是 {sizeof(WLAN_NOTIFICATION_DATA)}，預期 40"
            )
            return

        def _callback(data_ptr, context) -> None:
            self._on_notification(data_ptr, context)

        callback = ctypes.WINFUNCTYPE(None, POINTER(WLAN_NOTIFICATION_DATA), c_void_p)(_callback)
        self._callback = callback
        prev = DWORD()
        ret = WlanRegisterNotification(
            self.wlan.handle,
            DWORD(WLAN_NOTIFICATION_SOURCE_ACM),
            BOOL(0),
            callback,
            None,
            None,
            byref(prev),
        )
        if ret == 0:
            self._notify_ok = True
            return
        self._notify_error = f"WlanRegisterNotification 失敗: {ret}"
        self._callback = None

    def _unregister_notifications(self) -> None:
        if not self._notify_ok or not self.wlan.handle:
            return
        prev = DWORD()
        WlanRegisterNotification(
            self.wlan.handle,
            DWORD(0),
            BOOL(0),
            None,
            None,
            None,
            byref(prev),
        )
        self._notify_ok = False

    def _on_notification(self, data_ptr, context) -> None:
        del context
        if not self._alive or not data_ptr:
            return
        try:
            data = data_ptr.contents
            if int(data.NotificationSource) != WLAN_NOTIFICATION_SOURCE_ACM:
                return
            code = int(data.NotificationCode)
            if code not in (ACM_CONNECTION_COMPLETE, ACM_DISCONNECTED):
                return
            guid = str(data.InterfaceGuid).lower()
            ssid, reason = _notification_ssid(data)
            if code == ACM_DISCONNECTED:
                self._watch.down(guid, ssid)
            elif code == ACM_CONNECTION_COMPLETE:
                self._watch.up(guid, ssid, reason == 0)
        except Exception:
            return

    def __enter__(self) -> "WindowsBackend":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def interfaces(self) -> list[Iface]:
        return self.wlan.interfaces()

    def profiles(self, iface: Iface) -> list[str]:
        return self.wlan.profiles(iface)

    def sessions(self, iface: Iface) -> list[Session]:
        return load_sessions(iface.guid_str, limit=SESSION_LIMIT)

    def read(self, iface: Iface, sessions: list[Session]) -> Link:
        link = read_link(self.wlan, iface, sessions)
        key = link.guid_str.lower()
        if link.state == STATE_CONNECTED:
            opcode = link.rssi_dbm if link.rssi_source == "wlan_intf_opcode_rssi" else None
            dbm, source, held = prefer_live_rssi(
                opcode, link.signal_percent, self._rssi_hold.get(key), time.perf_counter()
            )
            if dbm is not None:
                link.rssi_dbm = dbm
                link.rssi_source = source
            if held is None:
                self._rssi_hold.pop(key, None)
            else:
                self._rssi_hold[key] = held
            if link.ssid:
                self._watch.remember(key, link.ssid)
        else:
            self._rssi_hold.pop(key, None)
        return link

    def reconnect_gaps(self, iface: Iface, sessions: list[Session]) -> list[ReconnectGap]:
        return merge_gaps(same_ssid_gaps(sessions), self._watch.rows(iface.guid_str))

    def scan(self, iface: Iface) -> list[dict]:
        self.wlan.scan(iface)
        time.sleep(2.5)
        rows = self.wlan.bss_cache(iface)
        rows.sort(key=lambda row: row["rssi_dbm"], reverse=True)
        return rows

    def disconnect(self, iface: Iface) -> None:
        self.wlan.disconnect(iface)

    def connect(self, iface: Iface, profile: str, timeout: float, reconnect: bool,
                bssid: bytes | None, hidden: bool, wait_ip: bool) -> Link:
        return connect_profile(self.wlan, iface, profile, timeout, reconnect, bssid, hidden, wait_ip)


class LinuxBackend:
    def __init__(self) -> None:
        self._watch = ReconnectWatch(SOURCE_POLL)

    def close(self) -> None:
        return None

    def __enter__(self) -> "LinuxBackend":
        return self

    def __exit__(self, *_args) -> None:
        return None

    def interfaces(self) -> list[Iface]:
        text = _stdout(["iw", "dev"])
        found: list[Iface] = []
        name = ""
        mac = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Interface "):
                if name:
                    found.append(_blank_iface(name, mac, "Linux Wi-Fi"))
                name = stripped.split(None, 1)[1]
                mac = ""
            elif stripped.startswith("addr ") and name:
                mac = stripped.split(None, 1)[1]
        if name:
            found.append(_blank_iface(name, mac, "Linux Wi-Fi"))
        if found:
            return found
        return self._interfaces_from_sysfs()

    def _interfaces_from_sysfs(self) -> list[Iface]:
        import os
        root = "/sys/class/net"
        found = []
        if not os.path.isdir(root):
            return found
        for name in sorted(os.listdir(root)):
            if not os.path.isdir(os.path.join(root, name, "wireless")):
                continue
            mac = ""
            addr_path = os.path.join(root, name, "address")
            try:
                mac = open(addr_path, encoding="ascii").read().strip()
            except OSError:
                mac = ""
            found.append(_blank_iface(name, mac, "Linux Wi-Fi"))
        return found

    def profiles(self, iface: Iface) -> list[str]:
        text = _stdout(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"])
        names = []
        for line in text.splitlines():
            if not line.strip():
                continue
            fields = _split_nmcli(line)
            if len(fields) >= 2 and "wireless" in fields[-1]:
                names.append(fields[0])
        return names

    def sessions(self, iface: Iface) -> list[Session]:
        del iface
        return []

    def reconnect_gaps(self, iface: Iface, sessions: list[Session]) -> list[ReconnectGap]:
        return merge_gaps(same_ssid_gaps(sessions), self._watch.rows(iface.guid_str))

    def _finish_read(self, iface: Iface, link: Link) -> Link:
        self._watch.observe(iface.guid_str, link.state, link.ssid)
        return link

    def read(self, iface: Iface, sessions: list[Session]) -> Link:
        del sessions
        link = Link(
            alias=iface.alias,
            description=iface.description,
            guid_str=iface.guid_str,
            sta_mac=iface.sta_mac,
            state=STATE_DISCONNECTED,
            ipv4=_ipv4_linux(iface.alias),
        )
        text = _stdout(["iw", "dev", iface.alias, "link"])
        if not text or "Not connected" in text:
            return self._finish_read(iface, link)
        match = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", text)
        if not match:
            return self._finish_read(iface, link)
        link.state = STATE_CONNECTED
        link.ap_mac = mac_text(parse_mac(match.group(1)))
        ssid = re.search(r"^\s*SSID:\s*(.*)$", text, re.M)
        freq = re.search(r"^\s*freq:\s+(\d+)", text, re.M)
        signal = re.search(r"^\s*signal:\s+(-?\d+)\s+dBm", text, re.M)
        tx = re.search(r"^\s*tx bitrate:\s+([0-9.]+)", text, re.M)
        rx = re.search(r"^\s*rx bitrate:\s+([0-9.]+)", text, re.M)
        link.ssid = ssid.group(1).strip() if ssid else ""
        link.profile = link.ssid
        if freq:
            link.freq_mhz = int(freq.group(1))
            link.channel = _freq_to_channel(link.freq_mhz)
        if signal:
            link.rssi_dbm = int(signal.group(1))
            link.signal_percent = _dbm_to_percent(link.rssi_dbm)
            link.rssi_source = "iw"
        if tx:
            link.tx_mbps = float(tx.group(1))
        if rx:
            link.rx_mbps = float(rx.group(1))
        link.phy = _phy_from_text(text)
        station = _stdout(["iw", "dev", iface.alias, "station", "dump"])
        timing = re.search(r"connected time:\s+(\d+)\s+seconds", station)
        if timing:
            seconds = int(timing.group(1))
            link.uptime_sec = float(seconds)
            link.connected_at = datetime.now(timezone.utc) - timedelta(seconds=seconds)
            link.connect_source = "iw station dump"
        if not link.phy:
            link.phy = _phy_from_text(station)
        return self._finish_read(iface, link)

    def scan(self, iface: Iface) -> list[dict]:
        rows = _scan_iw(iface.alias)
        if rows:
            return rows
        rows = _scan_nmcli()
        if rows:
            return rows
        raise OSError(0, "掃描失敗。Linux 需要 iw，或是 NetworkManager 的 nmcli")

    def disconnect(self, iface: Iface) -> None:
        done = _run(["nmcli", "device", "disconnect", iface.alias], timeout=15)
        if done is not None and done.returncode == 0:
            return
        done = _run(["iw", "dev", iface.alias, "disconnect"], timeout=10)
        if done is None or done.returncode != 0:
            detail = ""
            if done is not None:
                detail = (done.stderr or done.stdout or "").strip()
            raise OSError(0, detail or "斷線失敗。需要 nmcli 或 iw")

    def connect(self, iface: Iface, profile: str, timeout: float, reconnect: bool,
                bssid: bytes | None, hidden: bool, wait_ip: bool) -> Link:
        if reconnect:
            try:
                self.disconnect(iface)
            except OSError:
                pass
        started = time.perf_counter()
        command = ["nmcli", "-w", str(int(timeout)), "dev", "wifi", "connect", profile, "ifname", iface.alias]
        if bssid is not None:
            command.extend(["bssid", mac_text(bssid)])
        if hidden:
            command.extend(["hidden", "yes"])
        if not bssid and not hidden and profile in self.profiles(iface):
            command = ["nmcli", "-w", str(int(timeout)), "connection", "up", profile, "ifname", iface.alias]
        done = _run(command, timeout=timeout + 5)
        if done is None or done.returncode != 0:
            detail = ""
            if done is not None:
                detail = (done.stderr or done.stdout or "").strip()
            raise OSError(0, detail or f"連線 {profile} 失敗。這台 Linux 需要 NetworkManager")
        link = self.read(iface, [])
        link.measure_sec = time.perf_counter() - started
        if wait_ip:
            deadline = time.perf_counter() + timeout
            while time.perf_counter() < deadline:
                ips = [ip for ip in _ipv4_linux(iface.alias) if not ip.startswith("169.254.")]
                if ips:
                    link.ipv4 = ips
                    link.ipv4_sec = time.perf_counter() - started
                    break
                time.sleep(0.2)
        if link.state != STATE_CONNECTED:
            raise TimeoutError(f"nmcli 已結束，但 {iface.alias} 還沒連上 {profile}")
        return link


def _ipv4_linux(name: str) -> list[str]:
    text = _stdout(["ip", "-4", "-o", "addr", "show", "dev", name])
    return re.findall(r"\binet\s+(\d+\.\d+\.\d+\.\d+)", text)


def _scan_iw(name: str) -> list[dict]:
    done = _run(["iw", "dev", name, "scan"], timeout=15)
    if done is None or done.returncode != 0 or not done.stdout:
        return []
    rows = []
    block: list[str] = []

    def flush(lines: list[str]) -> None:
        if not lines:
            return
        head = lines[0]
        match = re.search(r"BSS\s+([0-9a-fA-F:]{17})", head)
        if not match:
            return
        body = "\n".join(lines)
        signal = re.search(r"signal:\s+(-?\d+(?:\.\d+)?)\s+dBm", body)
        ssid = re.search(r"^\s*SSID:\s*(.*)$", body, re.M)
        freq = re.search(r"^\s*freq:\s+(\d+)", body, re.M)
        if not signal:
            return
        rssi = int(float(signal.group(1)))
        freq_mhz = int(freq.group(1)) if freq else None
        rows.append({
            "ssid": ssid.group(1).strip() if ssid else "",
            "ap_mac": mac_text(parse_mac(match.group(1))),
            "rssi_dbm": rssi,
            "signal_percent": _dbm_to_percent(rssi),
            "freq_mhz": freq_mhz,
            "phy": _phy_from_text(body),
        })

    for line in done.stdout.splitlines():
        if line.startswith("BSS ") and block:
            flush(block)
            block = [line]
        else:
            block.append(line)
    flush(block)
    rows.sort(key=lambda row: row["rssi_dbm"], reverse=True)
    return rows


def _scan_nmcli() -> list[dict]:
    text = _stdout(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,FREQ", "device", "wifi", "list"])
    rows = []
    for line in text.splitlines():
        fields = _split_nmcli(line)
        if len(fields) < 4:
            continue
        ssid, bssid, signal, freq = fields[0], fields[1], fields[2], fields[3]
        try:
            percent = int(signal)
            rssi = quality_to_dbm(percent)
        except ValueError:
            continue
        try:
            if not mac_present(mac_text(parse_mac(bssid))):
                continue
            ap_mac = mac_text(parse_mac(bssid))
        except ValueError:
            continue
        freq_match = re.search(r"(\d+)", freq)
        freq_mhz = int(freq_match.group(1)) if freq_match else None
        rows.append({
            "ssid": ssid,
            "ap_mac": ap_mac,
            "rssi_dbm": rssi,
            "signal_percent": percent,
            "freq_mhz": freq_mhz,
            "phy": "",
        })
    rows.sort(key=lambda row: row["rssi_dbm"], reverse=True)
    return rows


class DarwinBackend:
    def __init__(self) -> None:
        self._watch = ReconnectWatch(SOURCE_POLL)

    def close(self) -> None:
        return None

    def __enter__(self) -> "DarwinBackend":
        return self

    def __exit__(self, *_args) -> None:
        return None

    def interfaces(self) -> list[Iface]:
        text = _stdout(["networksetup", "-listallhardwareports"])
        name = ""
        mac = ""
        is_wifi = False
        found: list[Iface] = []
        for line in text.splitlines():
            if line.startswith("Hardware Port:"):
                port = line.split(":", 1)[1].strip().casefold()
                is_wifi = "wi-fi" in port or "wi‑fi" in port or "airport" in port
                name = ""
                mac = ""
            elif line.startswith("Device:") and is_wifi:
                name = line.split(":", 1)[1].strip()
            elif line.startswith("Ethernet Address:") and is_wifi:
                mac = line.split(":", 1)[1].strip()
                if name:
                    found.append(_blank_iface(name, mac, "Wi-Fi"))
                    is_wifi = False
        return found

    def profiles(self, iface: Iface) -> list[str]:
        text = _stdout(["networksetup", "-listpreferredwirelessnetworks", iface.alias])
        names = []
        for line in text.splitlines():
            item = line.strip()
            if not item or item.startswith("Preferred networks"):
                continue
            names.append(item)
        return names

    def sessions(self, iface: Iface) -> list[Session]:
        del iface
        return []

    def reconnect_gaps(self, iface: Iface, sessions: list[Session]) -> list[ReconnectGap]:
        return merge_gaps(same_ssid_gaps(sessions), self._watch.rows(iface.guid_str))

    def _finish_read(self, iface: Iface, link: Link) -> Link:
        self._watch.observe(iface.guid_str, link.state, link.ssid)
        return link

    def read(self, iface: Iface, sessions: list[Session]) -> Link:
        del sessions
        link = Link(
            alias=iface.alias,
            description=iface.description,
            guid_str=iface.guid_str,
            sta_mac=iface.sta_mac,
            state=STATE_DISCONNECTED,
            ipv4=_ipv4_darwin(iface.alias),
        )
        parsed = _darwin_link(iface.alias)
        if not parsed or not (parsed.get("ssid") or parsed.get("ap_mac")):
            return self._finish_read(iface, link)
        link.state = STATE_CONNECTED
        link.ssid = parsed.get("ssid", "")
        link.profile = link.ssid
        link.ap_mac = parsed.get("ap_mac", "")
        link.rssi_dbm = parsed.get("rssi_dbm")
        if link.rssi_dbm is not None:
            link.signal_percent = _dbm_to_percent(link.rssi_dbm)
            link.rssi_source = parsed.get("source", "")
        link.channel = parsed.get("channel")
        link.freq_mhz = parsed.get("freq_mhz")
        link.phy = parsed.get("phy", "")
        link.tx_mbps = parsed.get("tx_mbps")
        return self._finish_read(iface, link)

    def scan(self, iface: Iface) -> list[dict]:
        rows = _scan_airport()
        if rows:
            return rows
        rows = _scan_airport_profiler()
        if rows:
            return rows
        raise OSError(0, "這台 macOS 讀不到附近 AP。需要 airport，或 system_profiler 裡的掃描結果")

    def disconnect(self, iface: Iface) -> None:
        swift = (
            "import CoreWLAN\n"
            f'try CWWiFiClient.shared().interface(withName: "{iface.alias}")?.disassociate()\n'
        )
        done = _run(["swift", "-e", swift], timeout=90)
        if done is not None and done.returncode == 0:
            return
        airport = _airport_bin()
        if airport:
            done = _run([airport, "-z"], timeout=10)
            if done is not None and done.returncode == 0:
                return
        raise OSError(0, "macOS 斷線失敗。需要 Swift 的 CoreWLAN，或舊版 airport -z")

    def connect(self, iface: Iface, profile: str, timeout: float, reconnect: bool,
                bssid: bytes | None, hidden: bool, wait_ip: bool) -> Link:
        del hidden
        if reconnect:
            try:
                self.disconnect(iface)
            except OSError:
                pass
        started = time.perf_counter()
        done = _run(["networksetup", "-setairportnetwork", iface.alias, profile], timeout=timeout + 5)
        if done is None or done.returncode != 0:
            detail = ""
            if done is not None:
                detail = (done.stderr or done.stdout or "").strip()
            raise OSError(0, detail or f"連線 {profile} 失敗。請先在 macOS 存過這個網路")
        deadline = time.perf_counter() + timeout
        link = self.read(iface, [])
        while link.state != STATE_CONNECTED and time.perf_counter() < deadline:
            time.sleep(0.3)
            link = self.read(iface, [])
        link.measure_sec = time.perf_counter() - started
        if link.state != STATE_CONNECTED:
            raise TimeoutError(f"{timeout:.0f} 秒內沒有連上 {profile}")
        if bssid is not None and link.ap_mac.upper() != mac_text(bssid).upper():
            raise OSError(0, f"已連上 {link.ap_mac}，不是指定的 {mac_text(bssid)}")
        if wait_ip:
            ip_deadline = time.perf_counter() + timeout
            while time.perf_counter() < ip_deadline:
                ips = [ip for ip in _ipv4_darwin(iface.alias) if not ip.startswith("169.254.")]
                if ips:
                    link.ipv4 = ips
                    link.ipv4_sec = time.perf_counter() - started
                    break
                time.sleep(0.3)
        return link


def _ipv4_darwin(name: str) -> list[str]:
    text = _stdout(["ipconfig", "getifaddr", name])
    ip = text.strip()
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
        return [ip]
    return []


def _airport_bin() -> str:
    import os
    path = (
        "/System/Library/PrivateFrameworks/Apple80211.framework/"
        "Versions/Current/Resources/airport"
    )
    if os.path.isfile(path):
        return path
    return ""


def _darwin_link(device: str) -> dict:
    airport = _airport_bin()
    if airport:
        text = _stdout([airport, "-I"])
        parsed = _parse_airport_info(text)
        if parsed.get("ssid"):
            parsed["source"] = "airport"
            return parsed
    text = _stdout(["wdutil", "info"], timeout=8)
    parsed = _parse_wdutil(text)
    if parsed.get("ssid"):
        parsed["source"] = "wdutil"
        return parsed
    text = _stdout(["system_profiler", "SPAirPortDataType", "-json"], timeout=25)
    parsed = _parse_profiler_current(text, device)
    if parsed.get("ssid"):
        parsed["source"] = "system_profiler"
    return parsed


def _parse_airport_info(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip()] = value.strip()
    ssid = values.get("SSID", "")
    if not ssid or ssid == "None":
        # Some macOS versions only fill the current SSID after association.
        # An empty SSID with a BSSID still counts as connected.
        ssid = ""
    bssid = values.get("BSSID", "")
    ap_mac = ""
    if bssid and bssid.lower() != "none":
        try:
            ap_mac = mac_text(parse_mac(bssid))
        except ValueError:
            ap_mac = ""
    rssi = _first_int(values.get("agrCtlRSSI", ""))
    channel = _first_int(values.get("channel", ""))
    tx = _first_float(values.get("lastTxRate", ""))
    phy = values.get("PHY Mode", "") or _phy_from_text(values.get("op mode", ""))
    freq = None
    if channel:
        freq = _channel_to_freq(channel)
    if not ssid and not ap_mac:
        return {}
    return {
        "ssid": ssid,
        "ap_mac": ap_mac,
        "rssi_dbm": rssi,
        "channel": channel,
        "freq_mhz": freq,
        "tx_mbps": tx,
        "phy": phy,
    }


def _parse_wdutil(text: str) -> dict:
    if "SSID" not in text:
        return {}
    values = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip().upper()] = value.strip()
    ssid = values.get("SSID", "")
    bssid = values.get("BSSID", "")
    ap_mac = ""
    try:
        if bssid:
            ap_mac = mac_text(parse_mac(bssid))
    except ValueError:
        ap_mac = ""
    rssi = _first_int(values.get("RSSI", ""))
    channel = _first_int(values.get("CHANNEL", ""))
    tx = _first_float(values.get("TX RATE", "") or values.get("TRANSMIT RATE", ""))
    phy = _phy_from_text(values.get("PHY MODE", "") or values.get("SUPPORTED PHY MODES", ""))
    if not ssid and not ap_mac:
        return {}
    return {
        "ssid": ssid,
        "ap_mac": ap_mac,
        "rssi_dbm": rssi,
        "channel": channel,
        "freq_mhz": _channel_to_freq(channel) if channel else None,
        "tx_mbps": tx,
        "phy": phy,
    }


def _parse_profiler_current(text: str, device: str) -> dict:
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    interfaces = []
    _collect_dicts(data, "spairport_airport_interfaces", interfaces)
    chosen = None
    for item in interfaces:
        name = item.get("spairport_airport_interface_name") or item.get("_name") or ""
        if device and name == device:
            chosen = item
            break
    if chosen is None and interfaces:
        chosen = interfaces[0]
    if not chosen:
        return {}
    current = chosen.get("spairport_current_network_information") or {}
    if not isinstance(current, dict) or not current:
        return {}
    ssid, info = next(iter(current.items()))
    if not isinstance(info, dict):
        info = {}
    signal = str(info.get("spairport_signal_noise", ""))
    rssi = _first_int(signal)
    channel = _first_int(str(info.get("spairport_network_channel", "")))
    phy = str(info.get("spairport_network_phymode", ""))
    rate = _first_float(str(info.get("spairport_network_rate", "")))
    bssid = str(info.get("spairport_network_bssid", "") or info.get("spairport_bssid", ""))
    ap_mac = ""
    try:
        if bssid:
            ap_mac = mac_text(parse_mac(bssid))
    except ValueError:
        ap_mac = ""
    return {
        "ssid": ssid,
        "ap_mac": ap_mac,
        "rssi_dbm": rssi,
        "channel": channel,
        "freq_mhz": _channel_to_freq(channel) if channel else None,
        "tx_mbps": rate,
        "phy": phy,
    }


def _collect_dicts(node, key: str, found: list) -> None:
    if isinstance(node, dict):
        value = node.get(key)
        if isinstance(value, list):
            found.extend(item for item in value if isinstance(item, dict))
        for child in node.values():
            _collect_dicts(child, key, found)
    elif isinstance(node, list):
        for child in node:
            _collect_dicts(child, key, found)


def _scan_airport() -> list[dict]:
    airport = _airport_bin()
    if not airport:
        return []
    text = _stdout([airport, "-s"], timeout=15)
    rows = []
    mac_re = re.compile(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")
    for line in text.splitlines()[1:]:
        match = mac_re.search(line)
        if not match:
            continue
        ssid = line[:match.start()].strip()
        rest = line[match.end():].split()
        if not rest:
            continue
        try:
            rssi = int(rest[0])
        except ValueError:
            continue
        channel = _first_int(rest[1]) if len(rest) > 1 else None
        rows.append({
            "ssid": ssid,
            "ap_mac": mac_text(parse_mac(match.group(1))),
            "rssi_dbm": rssi,
            "signal_percent": _dbm_to_percent(rssi),
            "freq_mhz": _channel_to_freq(channel) if channel else None,
            "phy": "",
        })
    rows.sort(key=lambda row: row["rssi_dbm"], reverse=True)
    return rows


def _scan_airport_profiler() -> list[dict]:
    text = _stdout(["system_profiler", "SPAirPortDataType", "-json"], timeout=25)
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    networks: list = []
    _collect_dicts(data, "spairport_airport_other_local_wireless_networks", networks)
    for item in networks:
        if not isinstance(item, dict):
            continue
        ssid = str(item.get("_name") or "")
        signal = str(item.get("spairport_signal_noise", ""))
        rssi = _first_int(signal)
        if rssi is None:
            continue
        channel = _first_int(str(item.get("spairport_network_channel", "")))
        bssid = str(item.get("spairport_network_bssid", "") or "")
        try:
            ap_mac = mac_text(parse_mac(bssid)) if bssid else ""
        except ValueError:
            ap_mac = ""
        rows.append({
            "ssid": ssid,
            "ap_mac": ap_mac,
            "rssi_dbm": rssi,
            "signal_percent": _dbm_to_percent(rssi),
            "freq_mhz": _channel_to_freq(channel) if channel else None,
            "phy": str(item.get("spairport_network_phymode", "")),
        })
    rows.sort(key=lambda row: row["rssi_dbm"], reverse=True)
    return rows


def _first_int(text: str) -> int | None:
    match = re.search(r"-?\d+", text or "")
    if not match:
        return None
    return int(match.group(0))


def _first_float(text: str) -> float | None:
    match = re.search(r"-?\d+(?:\.\d+)?", text or "")
    if not match:
        return None
    return float(match.group(0))


def _channel_to_freq(channel: int) -> int | None:
    if channel == 14:
        return 2484
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if 32 <= channel <= 196:
        return 5000 + channel * 5
    return None


def open_backend():
    if sys.platform == "win32":
        return WindowsBackend()
    if sys.platform == "darwin":
        return DarwinBackend()
    return LinuxBackend()


def _print_reconnect_report(iface: Iface, path: str) -> int:
    sessions = load_sessions(iface.guid_str, limit=SESSION_LIMIT)
    gaps = same_ssid_gaps(sessions)
    write_reconnect_report(path, gaps)
    if gaps:
        print(f"相同 SSID 再連上 {len(gaps)} 筆")
        for gap in gaps:
            print(
                f"{gap.ssid}  {local_stamp_ms(gap.down_at)} → {local_stamp_ms(gap.up_at)}  {format_gap(gap.gap_sec)}"
            )
    else:
        print("還沒有「斷線後再連回同一個 SSID」的紀錄")
    print(path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Windows STA 連上 SSID 後，讀取訊號強度、連線時間與 AP MAC。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "連線使用系統裡已存在的 WLAN 設定檔（名稱通常等於 SSID）。\n"
            "程式不處理密碼。還沒存過設定檔時，先在 Windows 連過一次，或用\n"
            "netsh wlan add profile 匯入。"
        ),
    )
    parser.add_argument("--gui", action="store_true", help="開啟圖形介面")
    parser.add_argument("--once", action="store_true", help="印出一次目前狀態後結束")
    parser.add_argument("--interface", help="介面名稱、描述、GUID 或索引。預設第一個 Wi-Fi")
    parser.add_argument("--connect", metavar="PROFILE", help="用已存在的設定檔連線，並計時")
    parser.add_argument("--bssid", help="連線時指定 AP MAC，例如 AA:BB:CC:DD:EE:FF")
    parser.add_argument("--hidden", action="store_true", help="目標是隱藏 SSID")
    parser.add_argument("--reconnect", action="store_true", help="先斷線再連，用來重測連線時間")
    parser.add_argument("--wait-ip", action="store_true", help="--connect 時一併等到取得非 APIPA 的 IPv4")
    parser.add_argument("--wait", action="store_true", help="等到介面變成已連線再輸出")
    parser.add_argument("--timeout", type=float, default=30, help="連線或等待的秒數，預設 30")
    parser.add_argument("--watch", type=float, metavar="SEC", help="每 SEC 秒印一次，直到 Ctrl+C")
    parser.add_argument("--profiles", action="store_true", help="列出這個介面的 WLAN 設定檔")
    parser.add_argument("--scan", action="store_true", help="掃描附近 AP，列出 BSSID 與 RSSI")
    parser.add_argument("--json", action="store_true", help="以 JSON 輸出")
    parser.add_argument(
        "--report",
        metavar="FILE",
        help="把斷線後再連上同一個 SSID 的間隔寫成 CSV（毫秒）後結束",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if sizeof(WLAN_CONNECTION_ATTRIBUTES) != 604:
        raise RuntimeError(
            f"WLAN_CONNECTION_ATTRIBUTES 大小是 {sizeof(WLAN_CONNECTION_ATTRIBUTES)}，預期 604"
        )
    if WLAN_ASSOCIATION_ATTRIBUTES.dot11Bssid.offset != 40:
        raise RuntimeError("BSSID 欄位偏移不對，結構對齊與 Windows 不一致")
    args = build_parser().parse_args(argv)
    text_mode = any((
        args.once,
        args.connect,
        args.wait,
        args.watch is not None,
        args.profiles,
        args.scan,
        args.json,
        args.report,
    ))
    if args.gui or not text_mode:
        from wifi_sta_gui import run_gui
        return run_gui(args.interface)
    _utf8_stdio()
    if args.report and sys.platform != "win32":
        print("相同 SSID 的毫秒間隔來自 Windows 事件記錄。這個系統沒有這份記錄。", file=sys.stderr)
        return 2
    bssid = parse_mac(args.bssid) if args.bssid else None
    try:
        with Wlan() as wlan:
            iface = pick_interface(wlan.interfaces(), args.interface)
            if args.report:
                return _print_reconnect_report(iface, args.report)
            if args.profiles:
                for name in wlan.profiles(iface):
                    print(name)
                return 0
            if args.scan:
                return scan_and_print(wlan, iface, args.json)
            link = None
            if args.connect:
                link = connect_profile(
                    wlan,
                    iface,
                    args.connect,
                    args.timeout,
                    args.reconnect,
                    bssid,
                    args.hidden,
                    args.wait_ip,
                )
            elif args.wait:
                print("等待 STA 連上 SSID ...")
                link = wait_until(
                    wlan,
                    iface,
                    lambda item: item.state == STATE_CONNECTED and mac_present(item.ap_mac),
                    args.timeout,
                    interval=0.2,
                )
                if link.state != STATE_CONNECTED:
                    print(
                        f"{args.timeout:.0f} 秒內沒有連線，最後狀態是"
                        f"{STATE_NAME.get(link.state, link.state)}"
                    )
                    return 1
                _fill_events_after_connect(wlan, iface, link)
            if args.watch:
                interval = args.watch if args.watch > 0 else 1
                sessions = load_sessions(iface.guid_str)
                next_events = time.perf_counter() + 5
                last_state = None
                if not args.json:
                    print_watch_header()
                while True:
                    now_mono = time.perf_counter()
                    if now_mono >= next_events:
                        sessions = load_sessions(iface.guid_str)
                        next_events = now_mono + 5
                    current = read_link(wlan, iface, sessions)
                    if current.state != last_state:
                        sessions = load_sessions(iface.guid_str)
                        current = read_link(wlan, iface, sessions)
                        last_state = current.state
                        next_events = time.perf_counter() + 5
                    if link is not None:
                        current.measure_sec = link.measure_sec
                        current.ipv4_sec = link.ipv4_sec
                    if args.json:
                        print(json.dumps(current.to_json(), ensure_ascii=False), flush=True)
                    else:
                        print_watch_row(current)
                    time.sleep(interval)
            sessions = load_sessions(iface.guid_str)
            current = link if link is not None else read_link(wlan, iface, sessions)
            if args.json:
                payload = current.to_json()
                if current.state != STATE_CONNECTED:
                    latest = _matching_session(sessions, "")
                    if latest and latest.connected:
                        now = datetime.now(timezone.utc)
                        payload["last_session"] = {
                            "ssid": latest.ssid or None,
                            "connect_sec": latest.connect_sec,
                            "assoc_sec": latest.assoc_sec,
                            "uptime_sec": latest.uptime_sec(now),
                            "connected_at": latest.connected.astimezone().isoformat(),
                            "disconnected_at": (
                                latest.disconnected.astimezone().isoformat()
                                if latest.disconnected else None
                            ),
                            "ap_mac": None,
                        }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print_link(current, sessions)
            return 0
    except TimeoutError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print()
        return 0


if __name__ == "__main__":
    sys.exit(main())
