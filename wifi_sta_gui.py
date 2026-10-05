#!/usr/bin/env python3
"""STA 連線監視的圖形介面。連線仍使用系統已儲存的 WLAN 設定檔。

「相同 SSID 重連」頁籤列出斷線後再連回同一個 SSID 的間隔，Windows 可到毫秒。
"""

from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from collections import deque
from datetime import datetime, timezone
from tkinter import filedialog
from tkinter import font as tkfont
from tkinter import ttk

from wifi_sta_monitor import (
    SOURCE_POLL,
    STATE_CONNECTED,
    STATE_NAME,
    Session,
    _matching_session,
    format_gap,
    format_seconds,
    local_stamp,
    local_stamp_ms,
    mac_present,
    open_backend,
    parse_mac,
    pick_interface,
    write_reconnect_report,
)

FONT = "Microsoft JhengHei UI"
BG = "#1c1f24"
CARD = "#262b33"
INK = "#e7e3d8"
MUTED = "#9aa3ad"
LINE = "#3dd6c6"
GRID = "#3a414c"
OK = "#8fce7a"
WARN = "#e6b35a"
BAD = "#e07a5f"
CHART_SEC = 60
RSSI_MIN = -100
RSSI_MAX = -20


class App:
    def __init__(self, interface: str | None = None) -> None:
        self.interface_wanted = interface
        self.root = tk.Tk()
        global FONT
        FONT = _choose_font(self.root)
        self.root.title("STA 連線監視")
        self.root.geometry("1080x920")
        self.root.minsize(980, 820)
        self.root.configure(bg=BG)

        self.samples: deque[tuple[float, int | None]] = deque(maxlen=240)
        self.link = None
        self.session: Session | None = None
        self.gaps = []
        self.scan_rows: list[dict] = []
        self.scan_sort: tuple[str, bool] | None = None
        self.scan_titles: dict[str, str] = {}
        self.scan_hint = tk.StringVar(value="點欄位標題排序。點兩下把 BSSID 填進連線欄位")
        self.busy = False
        self.paused = False
        self.poll_seconds = 1.0
        self.cmds: queue.Queue = queue.Queue()
        self.results: queue.Queue = queue.Queue()
        self.action_buttons: list[tk.Button] = []

        self._styles()
        self._build()
        self.worker = threading.Thread(target=self._worker, name="wlan", daemon=True)
        self.worker.start()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(100, self._drain)

    def _styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=INK, font=(FONT, 10))
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=CARD, foreground=INK, font=(FONT, 10))
        style.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=(FONT, 10))
        style.configure("Title.TLabel", background=BG, foreground=INK, font=(FONT, 14))
        style.configure("TCheckbutton", background=CARD, foreground=INK, font=(FONT, 10))
        style.configure("TCombobox", fieldbackground="#1e2228", background="#1e2228")
        style.configure(
            "Treeview",
            background="#1e2228",
            fieldbackground="#1e2228",
            foreground=INK,
            rowheight=24,
            font=(FONT, 10),
        )
        style.configure(
            "Treeview.Heading",
            background="#323844",
            foreground=INK,
            font=(FONT, 10),
        )
        style.map("Treeview", background=[("selected", "#245c56")], foreground=[("selected", INK)])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#323844",
            foreground=INK,
            padding=(12, 4),
            font=(FONT, 10),
        )
        style.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", LINE)])

    def _build(self) -> None:
        top = ttk.Frame(self.root)
        top.pack(fill="x", padx=16, pady=(14, 8))
        ttk.Label(top, text="STA 連線監視", style="Title.TLabel").pack(side="left")
        self.iface_var = tk.StringVar(value="讀取介面...")
        ttk.Label(top, textvariable=self.iface_var, style="Title.TLabel").pack(side="left", padx=(16, 0))

        self.pause_btn = self._button(top, "暫停", self._toggle_pause)
        self.pause_btn.pack(side="right")
        self._button(top, "立即更新", lambda: self._submit(("refresh",))).pack(side="right", padx=(0, 8))
        ttk.Label(top, text="秒", style="Title.TLabel").pack(side="right", padx=(0, 8))
        self.interval_box = ttk.Combobox(
            top, width=5, state="readonly", values=("0.5", "1", "2", "5")
        )
        self.interval_box.set("1")
        self.interval_box.pack(side="right")
        self.interval_box.bind("<<ComboboxSelected>>", self._on_interval)
        ttk.Label(top, text="更新", style="Title.TLabel").pack(side="right", padx=(0, 6))

        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True, padx=16)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(1, weight=1)

        info = ttk.Frame(body, style="Card.TFrame", padding=14)
        info.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 8))
        self._info(info)

        signal = ttk.Frame(body, style="Card.TFrame", padding=14)
        signal.grid(row=0, column=1, sticky="nsew", pady=(0, 8))
        ttk.Label(signal, text="訊號強度", style="Muted.TLabel").pack(anchor="w")
        self.rssi_big = tk.Label(
            signal, text="—", font=(FONT, 36), fg=LINE, bg=CARD, anchor="w"
        )
        self.rssi_big.pack(anchor="w", pady=(4, 0))
        self.quality_var = tk.StringVar(value="")
        tk.Label(
            signal, textvariable=self.quality_var, font=(FONT, 12), fg=MUTED, bg=CARD, anchor="w"
        ).pack(anchor="w")
        self.chart = tk.Canvas(signal, height=170, bg=CARD, highlightthickness=0)
        self.chart.pack(fill="both", expand=True, pady=(8, 0))
        self.chart.bind("<Configure>", lambda _event: self._draw())
        self.range_var = tk.StringVar(value=f"最近 {CHART_SEC} 秒")
        tk.Label(
            signal, textvariable=self.range_var, font=(FONT, 9), fg=MUTED, bg=CARD, anchor="w"
        ).pack(anchor="w")

        lower = ttk.Frame(body)
        lower.grid(row=1, column=0, columnspan=2, sticky="nsew")
        lower.columnconfigure(0, weight=1)
        lower.rowconfigure(1, weight=1)

        connect = ttk.Frame(lower, style="Card.TFrame", padding=12)
        connect.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self._connect_bar(connect)

        book = ttk.Notebook(lower)
        book.grid(row=1, column=0, sticky="nsew")
        self.book = book

        scan = ttk.Frame(book, style="Card.TFrame", padding=8)
        book.add(scan, text="附近 AP")
        ttk.Label(scan, textvariable=self.scan_hint, style="Muted.TLabel").pack(
            anchor="w", padx=4, pady=(0, 4)
        )
        columns = ("ssid", "mac", "rssi", "quality", "mhz", "phy")
        self.tree = ttk.Treeview(scan, columns=columns, show="headings", height=8)
        headings = {
            "ssid": ("SSID", 220),
            "mac": ("AP MAC", 160),
            "rssi": ("RSSI", 110),
            "quality": ("訊號", 90),
            "mhz": ("MHz", 90),
            "phy": ("PHY", 100),
        }
        self.scan_titles = {key: title for key, (title, _width) in headings.items()}
        for key, (title, width) in headings.items():
            self.tree.heading(
                key, text=title, anchor="w", command=lambda column=key: self._sort_scan(column)
            )
            self.tree.column(key, width=width, minwidth=width, anchor="w", stretch=True)
        scroll = ttk.Scrollbar(scan, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._use_selected_ap)
        self._gap_tab(book)

        self.status_var = tk.StringVar(value="讀取中...")
        tk.Label(
            self.root, textvariable=self.status_var, font=(FONT, 10), fg=MUTED, bg=BG, anchor="w"
        ).pack(fill="x", padx=16, pady=(6, 12))

    def _info(self, parent: ttk.Frame) -> None:
        labels = [
            ("狀態", "state"),
            ("SSID", "ssid"),
            ("AP MAC", "ap"),
            ("STA MAC", "sta"),
            ("頻道", "channel"),
            ("PHY", "phy"),
            ("速率", "rate"),
            ("IPv4", "ipv4"),
            ("連線時間", "connect"),
            ("關聯耗時", "assoc"),
            ("已連線", "uptime"),
            ("連上時間", "since"),
            ("再連回", "rejoin"),
        ]
        self.vars = {key: tk.StringVar(value="—") for _label, key in labels}
        for row, (label, key) in enumerate(labels):
            ttk.Label(parent, text=label, style="Muted.TLabel", width=10).grid(
                row=row, column=0, sticky="w", pady=2
            )
            ttk.Label(parent, textvariable=self.vars[key]).grid(
                row=row, column=1, sticky="w", padx=(8, 0), pady=2
            )
        parent.columnconfigure(1, weight=1)
        self.vars["rejoin"].set("讀取事件記錄...")
        self._button(parent, "複製 AP MAC", self._copy_ap).grid(
            row=2, column=2, sticky="e", padx=(12, 0)
        )

    def _gap_tab(self, book: ttk.Notebook) -> None:
        gap = ttk.Frame(book, style="Card.TFrame", padding=8)
        book.add(gap, text="相同 SSID 重連")
        head = ttk.Frame(gap, style="Card.TFrame")
        head.pack(fill="x", padx=4, pady=(0, 4))
        self.gap_var = tk.StringVar(
            value="斷線後再連上同一個 SSID。Windows 事件時間可到毫秒；Linux / macOS 這欄是輪詢，約 1 秒。"
        )
        ttk.Label(head, textvariable=self.gap_var, style="Muted.TLabel").pack(side="left")
        self._button(head, "輸出報告", self._export_report).pack(side="right")
        columns = ("ssid", "down", "up", "gap", "source")
        self.gap_tree = ttk.Treeview(gap, columns=columns, show="headings", height=8)
        headings = {
            "ssid": ("SSID", 180),
            "down": ("斷線", 190),
            "up": ("再連上", 190),
            "gap": ("間隔", 170),
            "source": ("來源", 200),
        }
        for key, (title, width) in headings.items():
            self.gap_tree.heading(key, text=title)
            self.gap_tree.column(key, width=width, anchor="w")
        scroll = ttk.Scrollbar(gap, orient="vertical", command=self.gap_tree.yview)
        self.gap_tree.configure(yscrollcommand=scroll.set)
        self.gap_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _export_report(self) -> None:
        if not self.gaps:
            self.status_var.set("還沒有「斷線後再連回同一個 SSID」的紀錄")
            return
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="輸出相同 SSID 重連報告",
            defaultextension=".csv",
            initialfile=f"ssid-reconnect-{stamp}.csv",
            filetypes=[("CSV", "*.csv"), ("所有檔案", "*.*")],
        )
        if not path:
            return
        try:
            count = write_reconnect_report(path, self.gaps)
        except OSError as exc:
            self.status_var.set(str(exc))
            return
        self.status_var.set(f"已寫出 {count} 筆到 {path}")

    def _connect_bar(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, text="設定檔", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        self.profile_box = ttk.Combobox(parent, width=28, state="readonly")
        self.profile_box.grid(row=0, column=1, sticky="w", padx=(6, 12))
        ttk.Label(parent, text="AP MAC", style="Muted.TLabel").grid(row=0, column=2, sticky="w")
        self.bssid_var = tk.StringVar()
        self.bssid_entry = tk.Entry(
            parent,
            textvariable=self.bssid_var,
            width=20,
            bg="#1e2228",
            fg=INK,
            insertbackground=INK,
            relief="flat",
            font=(FONT, 10),
        )
        self.bssid_entry.grid(row=0, column=3, sticky="w", padx=(6, 12), ipady=3)
        self.reconnect_var = tk.BooleanVar(value=False)
        self.wait_ip_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(parent, text="先斷線再連", variable=self.reconnect_var).grid(
            row=0, column=4, sticky="w"
        )
        ttk.Checkbutton(parent, text="等到 IPv4", variable=self.wait_ip_var).grid(
            row=0, column=5, sticky="w", padx=(8, 0)
        )
        connect_btn = self._button(parent, "連線", self._connect)
        connect_btn.grid(row=0, column=6, padx=(12, 6))
        disconnect_btn = self._button(parent, "斷線", lambda: self._submit(("disconnect",)))
        disconnect_btn.grid(row=0, column=7, padx=(0, 6))
        scan_btn = self._button(parent, "掃描", lambda: self._submit(("scan",)))
        scan_btn.grid(row=0, column=8)
        self.action_buttons.extend((connect_btn, disconnect_btn, scan_btn))
        ttk.Label(
            parent,
            text="連線用系統裡已存的設定檔，這裡不輸入密碼。",
            style="Muted.TLabel",
        ).grid(row=1, column=0, columnspan=9, sticky="w", pady=(8, 0))

    def _button(self, parent, text: str, command) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=command,
            font=(FONT, 10),
            bg="#323844",
            fg=INK,
            activebackground="#245c56",
            activeforeground=INK,
            relief="flat",
            padx=10,
            pady=4,
        )

    def _on_interval(self, _event=None) -> None:
        try:
            self.poll_seconds = float(self.interval_box.get())
        except ValueError:
            self.poll_seconds = 1.0

    def _toggle_pause(self) -> None:
        self.paused = not self.paused
        self.pause_btn.configure(text="繼續" if self.paused else "暫停")
        self.status_var.set("已暫停更新" if self.paused else "繼續更新")

    def _submit(self, cmd) -> None:
        if self.busy:
            self.status_var.set("請等目前的動作結束")
            return
        if cmd[0] in ("connect", "scan", "disconnect"):
            self.busy = True
            self._set_actions("disabled")
        self.cmds.put(cmd)

    def _set_actions(self, state: str) -> None:
        for button in self.action_buttons:
            button.configure(state=state)

    def _connect(self) -> None:
        profile = self.profile_box.get().strip()
        if not profile:
            self.status_var.set("請先選設定檔")
            return
        bssid = self.bssid_var.get().strip()
        if bssid:
            try:
                parse_mac(bssid)
            except ValueError as exc:
                self.status_var.set(str(exc))
                return
        self._submit(
            (
                "connect",
                profile,
                bssid,
                bool(self.reconnect_var.get()),
                bool(self.wait_ip_var.get()),
            )
        )

    def _copy_ap(self) -> None:
        mac = self.vars["ap"].get()
        if not mac_present(mac):
            self.status_var.set("目前沒有 AP MAC")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(mac)
        self.status_var.set(f"已複製 {mac}")

    def _use_selected_ap(self, _event) -> None:
        item = self.tree.focus()
        if not item:
            return
        mac = self.tree.set(item, "mac")
        ssid = self.tree.set(item, "ssid")
        self.bssid_var.set(mac)
        if ssid and ssid != "(hidden)":
            values = list(self.profile_box["values"])
            if ssid in values:
                self.profile_box.set(ssid)
        self.status_var.set(f"已填入 {mac}，按連線即指定這個 AP")

    def _worker(self) -> None:
        try:
            with open_backend() as backend:
                ifaces = backend.interfaces()
                iface = pick_interface(ifaces, self.interface_wanted)
                profiles = backend.profiles(iface)
                self.results.put(("ready", iface, profiles))
                sessions: list[Session] = []
                next_poll = 0.0
                next_events = 0.0
                held_timing: tuple[float | None, float | None] | None = None
                while True:
                    cmd = None
                    try:
                        cmd = self.cmds.get(timeout=0.05)
                    except queue.Empty:
                        pass
                    if cmd == "stop":
                        return
                    if cmd:
                        produced = self._run_command(backend, iface, cmd)
                        if produced is not None and produced.measure_sec is not None:
                            held_timing = (produced.measure_sec, produced.ipv4_sec)
                        sessions = backend.sessions(iface)
                        next_events = time.perf_counter() + 5
                        self._publish(backend, iface, sessions, held=held_timing)
                        self.results.put(("idle",))
                        next_poll = time.perf_counter() + self.poll_seconds
                        continue
                    if self.paused:
                        continue
                    now = time.perf_counter()
                    if now < next_poll:
                        continue
                    link = backend.read(iface, sessions)
                    if link.state != STATE_CONNECTED:
                        held_timing = None
                    self._publish(backend, iface, sessions, link, held_timing)
                    if now >= next_events:
                        sessions = backend.sessions(iface)
                        next_events = time.perf_counter() + 5
                    next_poll = time.perf_counter() + self.poll_seconds
        except Exception as exc:
            self.results.put(("error", str(exc)))
            self.results.put(("idle",))

    def _run_command(self, backend, iface, cmd):
        kind = cmd[0]
        try:
            if kind == "refresh":
                return None
            if kind == "disconnect":
                self.results.put(("status", "正在斷線..."))
                backend.disconnect(iface)
                return None
            if kind == "scan":
                self.results.put(("status", "掃描附近 AP..."))
                rows = backend.scan(iface)
                self.results.put(("scan", rows))
                self.results.put(("status", f"掃描完成，{len(rows)} 個 AP"))
                return None
            if kind == "connect":
                _kind, profile, bssid_text, reconnect, wait_ip = cmd
                self.results.put(("status", f"正在連線 {profile} ..."))
                bssid = parse_mac(bssid_text) if bssid_text else None
                link = backend.connect(
                    iface,
                    profile,
                    30,
                    reconnect,
                    bssid,
                    False,
                    wait_ip,
                )
                if link.measure_sec is not None:
                    self.results.put(
                        ("status", f"連上 {link.ssid}，程式計時 {format_seconds(link.measure_sec)}")
                    )
                else:
                    self.results.put(("status", f"目前是 {link.ssid or profile}"))
                return link
        except Exception as exc:
            self.results.put(("error", str(exc)))
        return None

    def _publish(self, backend, iface, sessions: list[Session], link=None, held=None) -> None:
        if link is None:
            link = backend.read(iface, sessions)
        if held and link.state == STATE_CONNECTED:
            link.measure_sec, link.ipv4_sec = held
        if link.state == STATE_CONNECTED:
            session = _matching_session(sessions, link.ssid)
        else:
            session = _matching_session(sessions, "")
        self.results.put(("link", link, session))
        self.results.put(("gaps", backend.reconnect_gaps(iface, sessions)))

    def _drain(self) -> None:
        try:
            while True:
                msg = self.results.get_nowait()
                self._apply(msg)
        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(100, self._drain)

    def _apply(self, msg) -> None:
        kind = msg[0]
        if kind == "ready":
            _kind, iface, profiles = msg
            self.iface_var.set(f"{iface.alias}    STA {iface.sta_mac}")
            self.profile_box["values"] = profiles
            if profiles:
                self.profile_box.set(profiles[0])
            self.status_var.set("監視中")
        elif kind == "link":
            _kind, link, session = msg
            self.link = link
            self.session = session
            rssi = link.rssi_dbm if link.state == STATE_CONNECTED else None
            self.samples.append((time.perf_counter(), rssi))
            self._show_link(link, session)
            self._draw()
        elif kind == "gaps":
            self._show_gaps(msg[1])
        elif kind == "scan":
            self._show_scan(msg[1])
        elif kind == "status":
            self.status_var.set(msg[1])
        elif kind == "error":
            self.status_var.set(msg[1])
        elif kind == "idle":
            self.busy = False
            self._set_actions("normal")

    def _show_link(self, link, session: Session | None) -> None:
        self.vars["state"].set(STATE_NAME.get(link.state, str(link.state)))
        self.vars["sta"].set(link.sta_mac or "—")
        connected = link.state == STATE_CONNECTED
        if connected:
            self.vars["ssid"].set(link.ssid or "—")
            self.vars["ap"].set(link.ap_mac or "—")
            self.vars["channel"].set(self._channel_text(link))
            self.vars["phy"].set(link.phy or "—")
            self.vars["rate"].set(self._rate_text(link))
            self.vars["ipv4"].set(", ".join(link.ipv4) if link.ipv4 else "—")
            self.vars["connect"].set(format_seconds(link.connect_sec))
            self.vars["assoc"].set(format_seconds(link.assoc_sec))
            extra = []
            if link.measure_sec is not None:
                extra.append(f"程式計時 {format_seconds(link.measure_sec)}")
            if link.ipv4_sec is not None:
                extra.append(f"IPv4 {format_seconds(link.ipv4_sec)}")
            uptime = format_seconds(link.uptime_sec)
            if extra:
                uptime = f"{uptime}    {'  '.join(extra)}"
            self.vars["uptime"].set(uptime)
            self.vars["since"].set(local_stamp(link.connected_at))
            if link.rssi_dbm is None:
                self.rssi_big.configure(text="—", fg=MUTED)
                self.quality_var.set("")
            else:
                self.rssi_big.configure(text=f"{link.rssi_dbm} dBm", fg=self._rssi_color(link.rssi_dbm))
                quality = f"{link.signal_percent}%" if link.signal_percent is not None else ""
                self.quality_var.set(quality)
            return

        self.vars["ssid"].set("—")
        self.vars["ap"].set("—")
        self.vars["channel"].set("—")
        self.vars["phy"].set("—")
        self.vars["rate"].set("—")
        self.vars["ipv4"].set(", ".join(link.ipv4) if link.ipv4 else "—")
        self.rssi_big.configure(text="—", fg=MUTED)
        self.quality_var.set("未連線")
        if session and session.connected:
            now = datetime.now(timezone.utc)
            self.vars["ssid"].set(f"上一筆 {session.ssid}" if session.ssid else "上一筆")
            self.vars["connect"].set(format_seconds(session.connect_sec))
            self.vars["assoc"].set(format_seconds(session.assoc_sec))
            self.vars["uptime"].set(format_seconds(session.uptime_sec(now)))
            self.vars["since"].set(local_stamp(session.connected))
        else:
            for key in ("connect", "assoc", "uptime", "since"):
                self.vars[key].set("—")

    def _show_gaps(self, gaps) -> None:
        self.gaps = list(gaps)
        self.gap_tree.delete(*self.gap_tree.get_children())
        for gap in reversed(self.gaps):
            self.gap_tree.insert(
                "",
                "end",
                values=(
                    gap.ssid,
                    local_stamp_ms(gap.down_at),
                    local_stamp_ms(gap.up_at),
                    format_gap(gap.gap_sec),
                    gap.source,
                ),
            )
        if not self.gaps:
            self.vars["rejoin"].set("還沒有斷線後再連回同一個 SSID")
            self.gap_var.set("斷線（事件 8003）到下一次連上同一個 SSID（事件 8001）。Windows 可到毫秒。")
            return
        last = self.gaps[-1]
        text = f"最近 {last.ssid}  {format_gap(last.gap_sec)}    共 {len(self.gaps)} 筆"
        if last.source == SOURCE_POLL:
            text += "    輪詢約 1 秒"
        self.vars["rejoin"].set(text)
        self.gap_var.set(text)

    def _sort_scan(self, column: str) -> None:
        if self.scan_sort and self.scan_sort[0] == column:
            self.scan_sort = (column, not self.scan_sort[1])
        else:
            self.scan_sort = (column, False)
        self._render_scan()

    def _scan_sort_value(self, row: dict, column: str):
        if column == "ssid":
            return (row.get("ssid") or "(hidden)").casefold()
        if column == "mac":
            return (row.get("ap_mac") or "").upper()
        if column == "rssi":
            return row.get("rssi_dbm")
        if column == "quality":
            return row.get("signal_percent")
        if column == "mhz":
            return row.get("freq_mhz")
        if column == "phy":
            return (row.get("phy") or "").casefold()
        return ""

    def _render_scan(self) -> None:
        rows = list(self.scan_rows)
        active, reverse = self.scan_sort if self.scan_sort else (None, False)
        if active:
            present = []
            blank = []
            for row in rows:
                value = self._scan_sort_value(row, active)
                if value is None or value == "":
                    blank.append(row)
                else:
                    present.append(row)
            present.sort(key=lambda row: self._scan_sort_value(row, active), reverse=reverse)
            rows = present + blank
        order_text = {
            "ssid": ("由 A 到 Z", "由 Z 到 A"),
            "mac": ("由小到大", "由大到小"),
            "rssi": ("由弱到強", "由強到弱"),
            "quality": ("由弱到強", "由強到弱"),
            "mhz": ("由低到高", "由高到低"),
            "phy": ("由 A 到 Z", "由 Z 到 A"),
        }
        hint = "點欄位標題排序。點兩下把 BSSID 填進連線欄位"
        if active:
            hint = f"{self.scan_titles[active]}：{order_text[active][1 if reverse else 0]}。再點一次換方向"
        self.scan_hint.set(hint)
        for key, title in self.scan_titles.items():
            mark = ""
            if key == active:
                mark = "↓ " if reverse else "↑ "
            self.tree.heading(key, text=f"{mark}{title}")
        self.tree.delete(*self.tree.get_children())
        for row in rows:
            freq = f"{row['freq_mhz']:.0f}" if row["freq_mhz"] else "—"
            rssi = "—" if row["rssi_dbm"] is None else f"{row['rssi_dbm']} dBm"
            quality = "—" if row["signal_percent"] is None else f"{row['signal_percent']}%"
            self.tree.insert(
                "",
                "end",
                values=(
                    row["ssid"] or "(hidden)",
                    row["ap_mac"],
                    rssi,
                    quality,
                    freq,
                    row["phy"],
                ),
            )

    def _show_scan(self, rows: list[dict]) -> None:
        self.scan_rows = list(rows)
        self._render_scan()

    def _draw(self) -> None:
        canvas = self.chart
        canvas.delete("all")
        width = canvas.winfo_width()
        height = canvas.winfo_height()
        if width < 20 or height < 20:
            return
        left, right, top, bottom = 42, 8, 8, 22
        inner_w = max(1, width - left - right)
        inner_h = max(1, height - top - bottom)
        for dbm in range(RSSI_MAX, RSSI_MIN - 1, -20):
            y = self._y(dbm, top, inner_h)
            canvas.create_line(left, y, width - right, y, fill=GRID)
            canvas.create_text(left - 6, y, text=str(dbm), fill=MUTED, anchor="e", font=(FONT, 8))
        points = [item for item in self.samples if item[1] is not None]
        if not points:
            canvas.create_text(
                left + inner_w / 2,
                top + inner_h / 2,
                text="連上之後這裡畫 RSSI",
                fill=MUTED,
                font=(FONT, 10),
            )
            return
        t_end = self.samples[-1][0]
        t0 = t_end - CHART_SEC
        for seconds in (0, 15, 30, 45, 60):
            x = left + (CHART_SEC - seconds) / CHART_SEC * inner_w
            canvas.create_text(
                x, height - 6, text=f"-{seconds}s" if seconds else "現在", fill=MUTED, font=(FONT, 8)
            )
        segment = []
        for stamp, rssi in self.samples:
            if rssi is None or stamp < t0:
                self._stroke(canvas, segment)
                segment = []
                continue
            x = left + (stamp - t0) / CHART_SEC * inner_w
            segment.append((x, self._y(rssi, top, inner_h)))
        self._stroke(canvas, segment)
        values = [rssi for _stamp, rssi in points if _stamp >= t0]
        if values:
            self.range_var.set(
                f"最近 {CHART_SEC} 秒    最小 {min(values)} dBm    最大 {max(values)} dBm"
            )

    def _stroke(self, canvas: tk.Canvas, segment: list[tuple[float, float]]) -> None:
        if len(segment) >= 2:
            flat = [coord for point in segment for coord in point]
            canvas.create_line(*flat, fill=LINE, width=2, smooth=False)
        elif len(segment) == 1:
            x, y = segment[0]
            canvas.create_oval(x - 2, y - 2, x + 2, y + 2, fill=LINE, outline=LINE)

    def _y(self, dbm: int, top: float, inner_h: float) -> float:
        clamped = min(RSSI_MAX, max(RSSI_MIN, dbm))
        span = RSSI_MAX - RSSI_MIN
        return top + (RSSI_MAX - clamped) / span * inner_h

    def _rssi_color(self, dbm: int) -> str:
        if dbm >= -60:
            return OK
        if dbm >= -75:
            return WARN
        return BAD

    def _channel_text(self, link) -> str:
        if link.channel is not None and link.freq_mhz is not None:
            return f"{link.channel}（{link.freq_mhz} MHz）"
        if link.channel is not None:
            return str(link.channel)
        if link.freq_mhz is not None:
            return f"{link.freq_mhz} MHz"
        return "—"

    def _rate_text(self, link) -> str:
        if link.tx_mbps is None or link.rx_mbps is None:
            return "—"
        return f"TX {link.tx_mbps:.0f} / RX {link.rx_mbps:.0f} Mbps"

    def close(self) -> None:
        self.cmds.put("stop")
        self.root.destroy()

    def run(self) -> int:
        self.root.mainloop()
        return 0


def _choose_font(root: tk.Tk) -> str:
    families = set(tkfont.families(root))
    for name in (
        "Microsoft JhengHei UI",
        "PingFang TC",
        "Noto Sans CJK TC",
        "Noto Sans CJK JP",
        "Source Han Sans TC",
        "WenQuanYi Micro Hei",
    ):
        if name in families:
            return name
    return "TkDefaultFont"


def run_gui(interface: str | None = None) -> int:
    try:
        app = App(interface)
    except tk.TclError as exc:
        print(f"無法開啟圖形介面: {exc}")
        return 2
    return app.run()


if __name__ == "__main__":
    raise SystemExit(run_gui())
