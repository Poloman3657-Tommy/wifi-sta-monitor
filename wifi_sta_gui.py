#!/usr/bin/env python3
"""GUI for STA connection monitoring. Connections use WLAN profiles saved in the system.

The reconnection history tab lists gaps from a disconnect to reconnecting to the same SSID,
with millisecond resolution on Windows.
"""

from __future__ import annotations

import os
import queue
import re
import threading
import time
import tkinter as tk
from collections import deque
from datetime import datetime
from pathlib import Path
from tkinter import filedialog
from tkinter import font as tkfont
from tkinter import ttk

from wifi_sta_monitor import (
    SOURCE_EVENT,
    SOURCE_NOTIFY,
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
# Shared palette so forms, tables and the chart keep a consistent visual hierarchy.
BG = "#0f172a"
CARD = "#182338"
FIELD = "#111c30"
INK = "#eef4ff"
MUTED = "#a4b4cb"
LINE = "#50d6c5"
GRID = "#2a3b55"
OK = "#7dd9ac"
WARN = "#f4ca76"
BAD = "#ff9696"
SOURCE_LABELS = {
    SOURCE_EVENT: "Windows 事件紀錄",
    SOURCE_NOTIFY: "即時通知",
    SOURCE_POLL: "輪詢取樣",
}
CHART_SEC = 60
# Minimum card widths and the default info:signal split (the old 3:2 grid weights).
INFO_MIN_W = 320
SIGNAL_MIN_W = 260
INFO_SHARE = 0.6
RSSI_MIN = -100
RSSI_MAX = -20


def iface_choices(ifaces) -> list[tuple[str, str]]:
    """Display label for each wireless interface, plus the stable key (GUID or name) used to switch."""
    choices: list[tuple[str, str]] = []
    used: set[str] = set()
    for iface in ifaces:
        description = (iface.description or "").strip()
        if description and description != iface.alias:
            label = f"{iface.alias}  ·  {description}"
        else:
            label = iface.alias
        if label in used:
            label = f"{label}  ·  {iface.guid_str}"
        used.add(label)
        choices.append((label, iface.guid_str))
    return choices


def scan_name_terms(text: str) -> list[str]:
    """Names separated by commas, semicolons or newlines. Matching is case-insensitive."""
    terms = []
    for part in re.split(r"[,，;；\n]+", text):
        term = part.strip().casefold()
        if term:
            terms.append(term)
    return terms


def scan_name_matches(ssid: str, terms: list[str]) -> bool:
    if not terms:
        return True
    folded = ssid.casefold()
    return any(term in folded for term in terms)


def scan_names_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "wifi-sta-monitor" / "scan-names.txt"


def load_scan_names() -> str:
    try:
        text = scan_names_path().read_text(encoding="utf-8")
    except OSError:
        return ""
    return text.replace("\r\n", "\n").replace("\n", ", ").strip(" ,")


def save_scan_names(text: str) -> None:
    path = scan_names_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def window_layout_path() -> Path:
    return scan_names_path().with_name("window.txt")


def _layout_int(lines: list[str], index: int) -> int | None:
    if len(lines) <= index:
        return None
    try:
        return int(lines[index].strip())
    except ValueError:
        return None


def load_window_layout() -> tuple[str, int | None, int | None]:
    """Geometry, vertical divider y, horizontal divider x. Older files lack the x line."""
    try:
        lines = window_layout_path().read_text(encoding="utf-8").splitlines()
    except OSError:
        return "", None, None
    geom = lines[0].strip() if lines else ""
    if not re.fullmatch(r"\d+x\d+(?:[+-]\d+){2}", geom):
        geom = ""
    return geom, _layout_int(lines, 1), _layout_int(lines, 2)


def save_window_layout(geom: str, sash: int, hsash: int) -> None:
    path = window_layout_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{geom}\n{sash}\n{hsash}\n", encoding="utf-8")


class App:
    def __init__(self, interface: str | None = None) -> None:
        self.interface_wanted = interface
        self._iface_keys: dict[str, str] = {}
        self._active_iface_key = ""
        self._iface_signature: tuple[str, ...] = ()
        self._switching = False
        self.root = tk.Tk()
        global FONT
        FONT = _choose_font(self.root)
        self.root.title("Wi-Fi 連線監控")
        self.root.minsize(960, 560)
        self.root.resizable(True, True)
        self.root.configure(bg=BG)
        self._layout_ready = False
        self._layout_job = None
        self._saved_sash: int | None = None
        self._saved_hsash: int | None = None

        self.samples: deque[tuple[float, int | None]] = deque(maxlen=240)
        self.link = None
        self.session: Session | None = None
        self.gaps = []
        self.scan_rows: list[dict] = []
        self.scan_sort: tuple[str, bool] | None = None
        self.scan_titles: dict[str, str] = {}
        self.scan_hint = tk.StringVar(
            value="留空可顯示全部網路；多個關鍵字請用逗號分隔。雙擊網路可帶入基地台 MAC。"
        )
        self.busy = False
        self.paused = False
        self.poll_seconds = 1.0
        self.cmds: queue.Queue = queue.Queue()
        self.results: queue.Queue = queue.Queue()
        self.action_buttons: list[tk.Button] = []

        self._styles()
        self._build()
        geom, sash, hsash = load_window_layout()
        self._saved_sash = sash
        self._saved_hsash = hsash
        height = min(980, self.root.winfo_screenheight() - 80)
        self.root.geometry(geom or f"1160x{height}")
        self.root.bind("<Configure>", self._on_root_configure)
        self.root.after(50, self._restore_sash)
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
        style.configure("Toolbar.TLabel", background=BG, foreground=MUTED, font=(FONT, 10))
        style.configure("Section.TLabel", background=CARD, foreground=INK, font=(FONT, 11, "bold"))
        style.configure("Value.TLabel", background=CARD, foreground=INK, font=(FONT, 10))
        # clam draws widget edges with bordercolor / lightcolor / darkcolor (light grey by
        # default); set all three on every widget below or white frames remain.
        edges = {"bordercolor": GRID, "lightcolor": GRID, "darkcolor": GRID}
        style.configure(
            "TCheckbutton", background=CARD, foreground=INK, font=(FONT, 10),
            indicatorbackground=FIELD, indicatorforeground=LINE,
            upperbordercolor=GRID, lowerbordercolor=GRID,
        )
        style.map(
            "TCheckbutton", background=[("active", CARD)],
            indicatorbackground=[("pressed", GRID), ("selected", FIELD)],
        )
        style.configure(
            "TCombobox", fieldbackground=FIELD, background=FIELD, foreground=INK,
            arrowcolor=INK, padding=5, arrowsize=14, **edges,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", FIELD)],
            background=[("active", GRID), ("readonly", FIELD)],
            foreground=[("disabled", MUTED), ("readonly", INK)],
            selectbackground=[("readonly", FIELD)],
            selectforeground=[("readonly", INK)],
            bordercolor=[("focus", LINE)],
        )
        for orient in ("Vertical", "Horizontal"):
            style.configure(
                f"{orient}.TScrollbar", troughcolor=CARD, background=GRID,
                arrowcolor=MUTED, gripcount=0, arrowsize=12, **edges,
            )
            style.map(
                f"{orient}.TScrollbar",
                background=[("pressed", LINE), ("active", "#354e6c")],
                arrowcolor=[("active", INK)],
            )
        self.root.option_add("*TCombobox*Listbox.background", FIELD)
        self.root.option_add("*TCombobox*Listbox.foreground", INK)
        self.root.option_add("*TCombobox*Listbox.selectBackground", GRID)
        self.root.option_add("*TCombobox*Listbox.font", (FONT, 10))
        style.configure(
            "Treeview",
            background=FIELD,
            fieldbackground=FIELD,
            foreground=INK,
            rowheight=32,
            borderwidth=0,
            font=(FONT, 10),
            **edges,
        )
        style.configure(
            "Treeview.Heading",
            background=GRID,
            foreground=INK,
            font=(FONT, 10, "bold"),
            padding=(10, 8),
            relief="flat",
            **edges,
        )
        style.map("Treeview.Heading", background=[("active", "#354e6c")])
        style.map("Treeview", background=[("selected", "#265b65")], foreground=[("selected", INK)])
        style.configure(
            "TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0),
            bordercolor=CARD, lightcolor=CARD, darkcolor=CARD,
        )
        style.configure(
            "TNotebook.Tab",
            background=BG,
            foreground=MUTED,
            padding=(18, 10),
            font=(FONT, 10),
            bordercolor=BG, lightcolor=BG, darkcolor=BG,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", CARD), ("active", FIELD)],
            foreground=[("selected", LINE), ("active", INK)],
            lightcolor=[("selected", CARD)],
            bordercolor=[("selected", CARD)],
        )

    def _build(self) -> None:
        top = ttk.Frame(self.root)
        top.pack(fill="x", padx=16, pady=(14, 8))
        brand = ttk.Frame(top)
        brand.pack(side="left")
        ttk.Label(brand, text="Wi-Fi 連線監控", style="Title.TLabel").pack(anchor="w")
        ttk.Label(brand, text="即時訊號 · 連線資訊 · 重連紀錄", style="Toolbar.TLabel").pack(anchor="w", pady=(3, 0))

        self.pause_btn = self._button(top, "暫停", self._toggle_pause)
        self.pause_btn.pack(side="right")
        self._button(top, "立即更新", lambda: self._submit(("refresh",))).pack(side="right", padx=(0, 8))
        ttk.Label(top, text="秒", style="Toolbar.TLabel").pack(side="right", padx=(0, 8))
        self.interval_box = ttk.Combobox(
            top, width=5, state="readonly", values=("0.5", "1", "2", "5")
        )
        self.interval_box.set("1")
        self.interval_box.pack(side="right")
        self.interval_box.bind("<<ComboboxSelected>>", self._on_interval)
        ttk.Label(top, text="更新間隔", style="Toolbar.TLabel").pack(side="right", padx=(0, 6))

        picker = ttk.Frame(self.root)
        picker.pack(fill="x", padx=16, pady=(0, 8))
        picker.columnconfigure(1, weight=1)
        ttk.Label(picker, text="無線網卡", style="Toolbar.TLabel").grid(row=0, column=0, sticky="w")
        self.iface_var = tk.StringVar(value="正在讀取無線網卡…")
        self.iface_box = ttk.Combobox(
            picker, textvariable=self.iface_var, state="readonly",
            font=(FONT, 10), style="Interface.TCombobox",
            postcommand=self._prepare_iface_dropdown,
        )
        self.iface_box.grid(row=0, column=1, sticky="ew", padx=(8, 0))
        self.iface_box.bind("<<ComboboxSelected>>", self._on_iface)
        self._iface_font = tkfont.Font(root=self.root, font=self.iface_box.cget("font"))
        self.iface_detail = ttk.Label(
            picker, textvariable=self.iface_var, style="Toolbar.TLabel",
            justify="left", wraplength=600,
        )
        self.iface_detail.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(4, 0))
        self.iface_detail.grid_remove()
        self.iface_box.bind("<Configure>", self._fit_iface_detail)
        self.iface_var.trace_add("write", self._fit_iface_detail)

        self.paned = tk.PanedWindow(
            self.root,
            orient=tk.VERTICAL,
            bg=GRID,
            sashwidth=6,
            sashrelief="flat",
            showhandle=False,
            sashcursor="sb_v_double_arrow",
            opaqueresize=True,
            bd=0,
        )
        self.paned.pack(fill="both", expand=True, padx=16)
        self.paned.bind("<ButtonRelease-1>", lambda _event: self._remember_layout())

        upper = ttk.Frame(self.paned)
        self.hpaned = tk.PanedWindow(
            upper,
            orient=tk.HORIZONTAL,
            bg=GRID,
            sashwidth=6,
            sashrelief="flat",
            showhandle=False,
            sashcursor="sb_h_double_arrow",
            opaqueresize=True,
            bd=0,
        )
        self.hpaned.pack(fill="both", expand=True, pady=(0, 8))
        self.hpaned.bind("<ButtonRelease-1>", lambda _event: self._remember_layout())
        info_wrap = tk.Frame(self.hpaned, bg=CARD)
        self._mount_info(info_wrap)

        signal = ttk.Frame(self.hpaned, style="Card.TFrame", padding=14)
        self.hpaned.add(info_wrap, minsize=INFO_MIN_W, stretch="always")
        self.hpaned.add(signal, minsize=SIGNAL_MIN_W, stretch="always")
        ttk.Label(signal, text="即時訊號", style="Section.TLabel").pack(anchor="w")
        self.rssi_big = tk.Label(
            signal, text="—", font=(FONT, 36, "bold"), fg=LINE, bg=CARD, anchor="w"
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

        lower = ttk.Frame(self.paned)
        lower.columnconfigure(0, weight=1)
        lower.rowconfigure(1, weight=1)
        self.paned.add(upper, minsize=180, stretch="never")
        self.paned.add(lower, minsize=200, stretch="always")

        connect = ttk.Frame(lower, style="Card.TFrame", padding=12)
        connect.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self._connect_bar(connect)

        book = ttk.Notebook(lower)
        book.grid(row=1, column=0, sticky="nsew")
        self.book = book

        scan = ttk.Frame(book, style="Card.TFrame", padding=8)
        book.add(scan, text="附近無線網路")
        name_row = ttk.Frame(scan, style="Card.TFrame")
        name_row.pack(fill="x", padx=4, pady=(0, 4))
        ttk.Label(name_row, text="篩選網路名稱", style="Muted.TLabel").pack(side="left")
        self.scan_filter_var = tk.StringVar()
        self.scan_filter_entry = tk.Entry(
            name_row,
            textvariable=self.scan_filter_var,
            bg=FIELD,
            fg=INK,
            insertbackground=INK,
            relief="flat",
            font=(FONT, 10),
        )
        self.scan_filter_entry.pack(side="left", fill="x", expand=True, padx=(8, 0), ipady=3)
        self.scan_filter_var.set(load_scan_names())
        scan_hint = ttk.Label(scan, textvariable=self.scan_hint, style="Muted.TLabel", wraplength=800)
        scan_hint.pack(fill="x", padx=4, pady=(4, 8))
        scan_hint.bind("<Configure>", lambda event: scan_hint.configure(wraplength=max(80, event.width)))
        columns = ("ssid", "mac", "rssi", "quality", "mhz", "phy")
        self.tree = ttk.Treeview(scan, columns=columns, show="headings", height=8)
        self.tree.tag_configure("alternate", background=CARD)
        headings = {
            "ssid": ("網路名稱（SSID）", 210),
            "mac": ("基地台 MAC", 160),
            "rssi": ("訊號強度", 110),
            "quality": ("訊號品質", 90),
            "mhz": ("頻率（MHz）", 110),
            "phy": ("無線標準", 100),
        }
        self.scan_titles = {key: title for key, (title, _width) in headings.items()}
        for key, (title, width) in headings.items():
            self.tree.heading(
                key, text=title, anchor="w", command=lambda column=key: self._sort_scan(column)
            )
            self.tree.column(key, width=width, minwidth=75, anchor="w", stretch=True)
        scroll = ttk.Scrollbar(scan, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._use_selected_ap)
        self.scan_filter_var.trace_add("write", self._on_scan_filter)
        self._gap_tab(book)

        self.status_var = tk.StringVar(value="正在載入連線資訊…")
        status = tk.Label(
            self.root, textvariable=self.status_var, font=(FONT, 10), fg=MUTED, bg=BG, anchor="w"
        )
        status.pack(fill="x", padx=16, pady=(8, 12))
        status.bind("<Configure>", lambda event: status.configure(wraplength=max(80, event.width)))

    def _fit_iface_detail(self, *_args) -> None:
        """Show the full name wrapped below the field when the selection overflows one line."""
        width = max(80, self.iface_box.winfo_width())
        self.iface_detail.configure(wraplength=width)
        if self._iface_font.measure(self.iface_var.get()) > width - 32:
            self.iface_detail.grid()
        else:
            self.iface_detail.grid_remove()

    def _prepare_iface_dropdown(self) -> None:
        """Keep native selection behaviour and let very long adapter names scroll horizontally."""
        box = self.iface_box
        labels = box.cget("values")
        text_width = max((self._iface_font.measure(label) for label in labels), default=0)
        box_width = box.winfo_width()
        # Keep the dropdown inside the main window; longer names use the horizontal scrollbar.
        width = min(max(box_width, text_width + 32), max(box_width, self.root.winfo_width() - 32))
        right_edge = self.root.winfo_rootx() + self.root.winfo_width() - 16
        offset = min(0, right_edge - box.winfo_rootx() - width)
        style = ttk.Style(self.root)
        style.configure("Interface.TCombobox", postoffset=(offset, 0, width - box_width, 0))
        try:
            # Tk 8.6's native Combobox popdown uses .f.l; leave its selection bindings untouched.
            popdown = str(box.tk.call("ttk::combobox::PopdownWindow", str(box)))
            listbox = f"{popdown}.f.l"
            scrollbar = f"{popdown}.f.hscroll"
            if not int(box.tk.call("winfo", "exists", scrollbar)):
                box.tk.call(
                    "ttk::scrollbar", scrollbar, "-orient", "horizontal",
                    "-command", (listbox, "xview"), "-takefocus", 0,
                )
                box.tk.call(listbox, "configure", "-xscrollcommand", (scrollbar, "set"))
            box.tk.call(listbox, "xview", "moveto", 0)
            if text_width + 32 > width:
                box.tk.call(
                    "grid", scrollbar, "-row", 1, "-column", 0,
                    "-columnspan", 2, "-sticky", "ew",
                )
            else:
                box.tk.call("grid", "remove", scrollbar)
        except tk.TclError as exc:
            style.configure("Interface.TCombobox", postoffset=(0, 0, 0, 0))
            self.status_var.set(f"無法調整介面卡選單：{exc}。選取後仍可查看完整名稱。")

    def _mount_info(self, parent: tk.Frame) -> None:
        canvas = tk.Canvas(parent, bg=CARD, highlightthickness=0, bd=0)
        scroll = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas, style="Card.TFrame", padding=14)
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        self.info_canvas = canvas
        self.info_scroll = scroll

        def fit(event) -> None:
            canvas.itemconfigure(window_id, width=event.width)
            self._sync_info_scroll()

        inner.bind("<Configure>", lambda _event: self._sync_info_scroll())
        canvas.bind("<Configure>", fit)
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        self._info(inner)
        inner.update_idletasks()
        canvas.configure(height=max(inner.winfo_reqheight(), 120))
        self._bind_info_wheel(inner)
        canvas.bind("<MouseWheel>", self._info_wheel)

    def _bind_info_wheel(self, widget: tk.Misc) -> None:
        widget.bind("<MouseWheel>", self._info_wheel)
        for child in widget.winfo_children():
            self._bind_info_wheel(child)

    def _info_wheel(self, event) -> str | None:
        if self.info_scroll.winfo_ismapped():
            self.info_canvas.yview_scroll(int(-event.delta / 120), "units")
            return "break"
        return None

    def _sync_info_scroll(self) -> None:
        canvas = self.info_canvas
        bbox = canvas.bbox("all")
        canvas.configure(scrollregion=bbox or (0, 0, 0, 0))
        needed = (bbox[3] - bbox[1]) if bbox else 0
        if canvas.winfo_height() > 1 and canvas.winfo_height() + 2 < needed:
            if not self.info_scroll.winfo_ismapped():
                self.info_scroll.pack(side="right", fill="y")
        elif self.info_scroll.winfo_ismapped():
            self.info_scroll.pack_forget()
            canvas.yview_moveto(0)

    def _restore_sash(self) -> None:
        self._place_sash(self._saved_sash, self._saved_hsash)

    def _place_sash(self, y: int | None, x: int | None, tries: int = 8) -> None:
        self.root.update_idletasks()
        height = self.paned.winfo_height()
        width = self.hpaned.winfo_width()
        if height < 80 or width < INFO_MIN_W + SIGNAL_MIN_W:
            if tries > 0:
                self.root.after(50, lambda: self._place_sash(y, x, tries - 1))
            else:
                self._layout_ready = True
            return
        if y is not None:
            y = max(180, min(int(y), height - 200))
            self.paned.sash_place(0, 0, y)
        if x is None:
            x = int(width * INFO_SHARE)
        x = max(INFO_MIN_W, min(int(x), width - SIGNAL_MIN_W))
        self.hpaned.sash_place(0, x, 0)
        self._layout_ready = True

    def _remember_layout(self) -> None:
        self._layout_job = None
        if not self._layout_ready or not self.root.winfo_exists():
            return
        try:
            _x, y = self.paned.sash_coord(0)
            x, _y = self.hpaned.sash_coord(0)
            save_window_layout(self.root.geometry(), int(y), int(x))
        except (OSError, tk.TclError):
            return

    def _on_root_configure(self, event) -> None:
        if event.widget is not self.root or not self._layout_ready:
            return
        if self._layout_job is not None:
            self.root.after_cancel(self._layout_job)
        self._layout_job = self.root.after(400, self._remember_layout)

    def _info(self, parent: ttk.Frame) -> None:
        labels = [
            ("連線狀態", "state"),
            ("網路名稱", "ssid"),
            ("基地台 MAC", "ap"),
            ("本機 MAC", "sta"),
            ("頻道", "channel"),
            ("無線標準", "phy"),
            ("連線速率", "rate"),
            ("IPv4 位址", "ipv4"),
            ("連線耗時", "connect"),
            ("關聯耗時", "assoc"),
            ("持續時間", "uptime"),
            ("連線建立於", "since"),
            ("重連間隔", "rejoin"),
        ]
        self.vars = {key: tk.StringVar(value="—") for _label, key in labels}
        ttk.Label(parent, text="連線概況", style="Section.TLabel").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        for row, (label, key) in enumerate(labels, start=1):
            ttk.Label(parent, text=label, style="Muted.TLabel", width=10).grid(
                row=row, column=0, sticky="nw", pady=3
            )
            value = ttk.Label(parent, textvariable=self.vars[key], style="Value.TLabel", wraplength=280)
            value.grid(
                row=row, column=1, sticky="ew", padx=(8, 0), pady=3
            )
            # Wrap long SSIDs, IPv4 lists and timings to the available width so the copy button stays visible.
            value.bind("<Configure>", lambda event, widget=value: widget.configure(wraplength=max(80, event.width)))
            if key == "state":
                self.state_label = value
        parent.columnconfigure(1, weight=1)
        self.vars["rejoin"].set("正在讀取重連紀錄…")
        self._button(parent, "複製", self._copy_ap).grid(
            row=3, column=2, sticky="ne", padx=(12, 0)
        )

    def _gap_tab(self, book: ttk.Notebook) -> None:
        gap = ttk.Frame(book, style="Card.TFrame", padding=8)
        book.add(gap, text="重新連線紀錄")
        head = ttk.Frame(gap, style="Card.TFrame")
        head.pack(fill="x", padx=4, pady=(0, 4))
        self.gap_var = tk.StringVar(
            value="記錄同一網路的斷線至重連間隔。Windows 使用事件時間；Linux / macOS 依更新間隔取樣。"
        )
        self._button(head, "匯出 CSV", self._export_report).pack(side="right", padx=(12, 0))
        gap_hint = ttk.Label(head, textvariable=self.gap_var, style="Muted.TLabel", wraplength=700)
        gap_hint.pack(side="left", fill="x", expand=True)
        gap_hint.bind("<Configure>", lambda event: gap_hint.configure(wraplength=max(80, event.width)))
        columns = ("ssid", "down", "up", "gap", "source")
        self.gap_tree = ttk.Treeview(gap, columns=columns, show="headings", height=8)
        self.gap_tree.tag_configure("alternate", background=CARD)
        headings = {
            "ssid": ("網路名稱（SSID）", 180),
            "down": ("斷線時間", 190),
            "up": ("重新連線時間", 190),
            "gap": ("重連間隔", 170),
            "source": ("來源", 200),
        }
        for key, (title, width) in headings.items():
            self.gap_tree.heading(key, text=title, anchor="w")
            self.gap_tree.column(key, width=width, anchor="w")
        scroll = ttk.Scrollbar(gap, orient="vertical", command=self.gap_tree.yview)
        self.gap_tree.configure(yscrollcommand=scroll.set)
        self.gap_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _export_report(self) -> None:
        if not self.gaps:
            self.status_var.set("尚無同一網路的重新連線紀錄。")
            return
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="匯出重新連線紀錄",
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
        self.status_var.set(f"已匯出 {count} 筆紀錄：{path}")

    def _connect_bar(self, parent: ttk.Frame) -> None:
        # Narrow windows scroll horizontally, keeping one row without clipping any action.
        canvas = tk.Canvas(parent, bg=CARD, highlightthickness=0, height=44)
        canvas.pack(fill="x")
        scroll = ttk.Scrollbar(parent, orient="horizontal", command=canvas.xview)
        canvas.configure(xscrollcommand=scroll.set)
        row = ttk.Frame(canvas, style="Card.TFrame")
        window_id = canvas.create_window((0, 0), window=row, anchor="nw")
        row.columnconfigure(2, weight=1)
        row.columnconfigure(4, weight=1)

        def fit(_event=None) -> None:
            available = canvas.winfo_width()
            required = row.winfo_reqwidth()
            canvas.itemconfigure(window_id, width=max(available, required))
            canvas.configure(height=row.winfo_reqheight(), scrollregion=canvas.bbox("all"))
            if required > available:
                scroll.pack(fill="x", pady=(4, 0))
            else:
                scroll.pack_forget()
                canvas.xview_moveto(0)

        canvas.bind("<Configure>", fit)
        row.bind("<Configure>", fit)
        ttk.Label(row, text="連線設定", style="Section.TLabel").grid(row=0, column=0, padx=(0, 12))
        ttk.Label(row, text="設定檔", style="Muted.TLabel").grid(row=0, column=1)
        self.profile_box = ttk.Combobox(row, width=16, state="readonly")
        self.profile_box.grid(row=0, column=2, sticky="ew", padx=(6, 12))
        ttk.Label(row, text="基地台 MAC（選填）", style="Muted.TLabel").grid(row=0, column=3)
        self.bssid_var = tk.StringVar()
        self.bssid_entry = tk.Entry(
            row,
            textvariable=self.bssid_var,
            width=17,
            bg=FIELD,
            fg=INK,
            insertbackground=INK,
            relief="flat",
            font=(FONT, 10),
        )
        self.bssid_entry.grid(row=0, column=4, sticky="ew", padx=(6, 12), ipady=6)
        self.reconnect_var = tk.BooleanVar(value=False)
        self.wait_ip_var = tk.BooleanVar(value=False)
        actions = ttk.Frame(row, style="Card.TFrame")
        actions.grid(row=0, column=5, sticky="ew")
        ttk.Checkbutton(actions, text="先中斷再重新連線", variable=self.reconnect_var).pack(side="left")
        ttk.Checkbutton(actions, text="等待取得 IPv4", variable=self.wait_ip_var).pack(side="left", padx=(8, 12))
        scan_btn = self._button(actions, "掃描網路", lambda: self._submit(("scan",)))
        scan_btn.pack(side="right")
        disconnect_btn = self._button(actions, "中斷連線", lambda: self._submit(("disconnect",)))
        disconnect_btn.pack(side="right", padx=4)
        connect_btn = self._button(actions, "連線", self._connect, primary=True)
        connect_btn.pack(side="right")
        # The single-row actions use tighter padding; buttons elsewhere keep their size.
        for button in (connect_btn, disconnect_btn, scan_btn):
            button.configure(padx=8, pady=3)
        self.action_buttons.extend((connect_btn, disconnect_btn, scan_btn))

    def _button(self, parent, text: str, command, *, primary: bool = False) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=command,
            font=(FONT, 10),
            bg=LINE if primary else GRID,
            fg=BG if primary else INK,
            activebackground=OK if primary else "#354e6c",
            activeforeground=BG if primary else INK,
            disabledforeground=MUTED,
            relief="flat",
            padx=14,
            pady=7,
            cursor="hand2",
            highlightbackground=GRID,
            highlightcolor=LINE,
            highlightthickness=1,
            bd=0,
        )

    def _on_interval(self, _event=None) -> None:
        try:
            self.poll_seconds = float(self.interval_box.get())
        except ValueError:
            self.poll_seconds = 1.0

    def _toggle_pause(self) -> None:
        self.paused = not self.paused
        self.pause_btn.configure(text="恢復更新" if self.paused else "暫停")
        self.status_var.set("已暫停更新" if self.paused else "已恢復即時更新")

    def _submit(self, cmd) -> None:
        if self.busy:
            self.status_var.set("正在處理操作，請稍候。")
            return
        if cmd[0] in ("connect", "scan", "disconnect"):
            self.busy = True
            self._set_actions("disabled")
        self.cmds.put(cmd)

    def _set_actions(self, state: str) -> None:
        for button in self.action_buttons:
            button.configure(state=state)
        if hasattr(self, "iface_box"):
            self.iface_box.configure(state="disabled" if state == "disabled" else "readonly")

    def _label_for_key(self, key: str) -> str:
        wanted = key.lower()
        for label, item in self._iface_keys.items():
            if item.lower() == wanted:
                return label
        return ""

    def _restore_iface_label(self) -> None:
        label = self._label_for_key(self._active_iface_key)
        if label:
            self.iface_var.set(label)

    def _apply_ifaces(self, ifaces, active) -> None:
        choices = iface_choices(ifaces)
        labels = [label for label, _key in choices]
        self._iface_keys = {label: key for label, key in choices}
        signature = tuple(labels)
        if signature != self._iface_signature:
            self._iface_signature = signature
            self.iface_box["values"] = labels
        if active is not None:
            self._active_iface_key = active.guid_str
        if self._switching:
            return
        label = self._label_for_key(self._active_iface_key)
        if label and self.iface_var.get() != label:
            self.iface_var.set(label)

    def _set_profiles(self, profiles: list[str]) -> None:
        current = self.profile_box.get().strip()
        self.profile_box["values"] = profiles
        if current in profiles:
            self.profile_box.set(current)
        elif profiles:
            self.profile_box.set(profiles[0])
        else:
            self.profile_box.set("")

    def _on_iface(self, _event=None) -> None:
        label = self.iface_var.get()
        key = self._iface_keys.get(label, "")
        if not key or key.lower() == self._active_iface_key.lower():
            return
        if self.busy or self._switching:
            self._restore_iface_label()
            self.status_var.set("正在處理操作，請稍候。")
            return
        self._switching = True
        self.busy = True
        self._set_actions("disabled")
        self.status_var.set("正在切換無線網卡…")
        self.cmds.put(("use_interface", key))

    def _connect(self) -> None:
        profile = self.profile_box.get().strip()
        if not profile:
            self.status_var.set("請先選擇 Wi-Fi 設定檔。")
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
            self.status_var.set("目前沒有可複製的基地台 MAC。")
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
        if ssid and ssid != "（隱藏網路）":
            values = list(self.profile_box["values"])
            if ssid in values:
                self.profile_box.set(ssid)
        self.status_var.set(f"已帶入基地台 MAC：{mac}。按「連線」即可使用。")

    def _worker(self) -> None:
        try:
            with open_backend() as backend:
                ifaces = backend.interfaces()
                iface = pick_interface(ifaces, self.interface_wanted)
                profiles = backend.profiles(iface)
                self.results.put(("ready", iface, profiles, ifaces))
                sessions: list[Session] = []
                next_poll = 0.0
                next_events = 0.0
                next_ifaces = time.perf_counter() + 3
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
                        if isinstance(cmd, tuple) and cmd[0] == "use_interface":
                            try:
                                iface, sessions = self._switch_interface(backend, cmd[1])
                                held_timing = None
                            except Exception as exc:
                                self.results.put(("error", str(exc)))
                                self.results.put(("switch_failed",))
                            self.results.put(("idle",))
                            next_poll = time.perf_counter() + self.poll_seconds
                            next_events = time.perf_counter() + 5
                            next_ifaces = time.perf_counter() + 3
                            continue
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
                    if now >= next_ifaces:
                        fresh = backend.interfaces()
                        self.results.put(("ifaces", fresh, iface))
                        still_here = any(
                            item.guid_str.lower() == iface.guid_str.lower() for item in fresh
                        )
                        if fresh and not still_here:
                            try:
                                iface, sessions = self._switch_interface(backend, fresh[0].guid_str)
                                held_timing = None
                            except Exception as exc:
                                self.results.put(("error", str(exc)))
                        next_ifaces = now + 3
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
                self.results.put(("status", "正在中斷連線…"))
                backend.disconnect(iface)
                return None
            if kind == "scan":
                self.results.put(("status", "正在掃描附近無線網路…"))
                rows = backend.scan(iface)
                self.results.put(("scan", rows))
                return None
            if kind == "connect":
                _kind, profile, bssid_text, reconnect, wait_ip = cmd
                self.results.put(("status", f"正在連線至 {profile}…"))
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
                        ("status", f"已連線至 {link.ssid}，連線操作耗時 {format_seconds(link.measure_sec)}")
                    )
                else:
                    self.results.put(("status", f"目前連線至 {link.ssid or profile}"))
                return link
        except Exception as exc:
            self.results.put(("error", str(exc)))
        return None

    def _switch_interface(self, backend, wanted: str):
        ifaces = backend.interfaces()
        iface = pick_interface(ifaces, wanted)
        profiles = backend.profiles(iface)
        sessions = backend.sessions(iface)
        self.results.put(("switched", iface, profiles, ifaces))
        self._publish(backend, iface, sessions)
        return iface, sessions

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
            _kind, iface, profiles, ifaces = msg
            self._apply_ifaces(ifaces, iface)
            self._set_profiles(profiles)
            self.status_var.set("即時監控中")
        elif kind == "ifaces":
            _kind, ifaces, iface = msg
            self._apply_ifaces(ifaces, iface)
        elif kind == "switched":
            _kind, iface, profiles, ifaces = msg
            self._switching = False
            self.samples.clear()
            self.scan_rows.clear()
            self._render_scan()
            self.gaps = []
            self.gap_tree.delete(*self.gap_tree.get_children())
            self._apply_ifaces(ifaces, iface)
            self._set_profiles(profiles)
            self.status_var.set(f"已切換到 {iface.alias}")
        elif kind == "switch_failed":
            self._switching = False
            self._restore_iface_label()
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
        self.state_label.configure(foreground=OK if link.state == STATE_CONNECTED else WARN)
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
                quality = f"訊號品質 {link.signal_percent}%" if link.signal_percent is not None else "訊號品質未知"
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
            name = session.ssid or "上一筆"
            self.vars["ssid"].set(f"上次 {name}（已斷線）")
            self.vars["connect"].set(format_seconds(session.connect_sec))
            self.vars["assoc"].set(format_seconds(session.assoc_sec))
            if session.disconnected:
                self.vars["uptime"].set(format_seconds(session.uptime_sec(session.disconnected)))
            else:
                self.vars["uptime"].set("已斷線")
            self.vars["since"].set(local_stamp(session.connected))
        else:
            for key in ("connect", "assoc", "uptime", "since"):
                self.vars[key].set("—")

    def _show_gaps(self, gaps) -> None:
        self.gaps = list(gaps)
        self.gap_tree.delete(*self.gap_tree.get_children())
        for index, gap in enumerate(reversed(self.gaps)):
            self.gap_tree.insert(
                "",
                "end",
                values=(
                    gap.ssid,
                    local_stamp_ms(gap.down_at),
                    local_stamp_ms(gap.up_at),
                    format_gap(gap.gap_sec),
                    SOURCE_LABELS.get(gap.source, gap.source),
                ),
                tags=("alternate",) if index % 2 else (),
            )
        if not self.gaps:
            self.vars["rejoin"].set("尚無重連紀錄")
            self.gap_var.set("尚無紀錄。重連間隔是斷線後，再次連上同一網路所需的時間。")
            return
        last = self.gaps[-1]
        text = f"最近 {last.ssid}  {format_gap(last.gap_sec)}    共 {len(self.gaps)} 筆"
        if last.source == SOURCE_POLL:
            text += "    輪詢取樣"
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
            return (row.get("ssid") or "（隱藏網路）").casefold()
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

    def _on_scan_filter(self, *_args) -> None:
        try:
            save_scan_names(self.scan_filter_var.get())
        except OSError as exc:
            self.status_var.set(f"無法儲存篩選條件：{exc}")
        shown = self._render_scan()
        if self.scan_rows and self.status_var.get().startswith("掃描完成"):
            self.status_var.set(self._scan_status(shown))

    def _scan_status(self, shown: int) -> str:
        total = len(self.scan_rows)
        if scan_name_terms(self.scan_filter_var.get()):
            return f"掃描完成：顯示 {shown} / {total} 個基地台"
        return f"掃描完成：找到 {total} 個基地台"

    def _render_scan(self) -> int:
        terms = scan_name_terms(self.scan_filter_var.get()) if hasattr(self, "scan_filter_var") else []
        rows = [row for row in self.scan_rows if scan_name_matches(row.get("ssid") or "", terms)]
        shown = len(rows)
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
        hint = "點擊欄位標題排序；雙擊網路可帶入基地台 MAC。"
        if active:
            hint = f"{self.scan_titles[active]}：{order_text[active][1 if reverse else 0]}；再次點擊可反向排序。"
        if terms:
            if shown:
                hint = f"符合篩選：{shown} / {len(self.scan_rows)}。{hint}"
            else:
                hint = f"符合篩選：0 / {len(self.scan_rows)}。找不到包含這些關鍵字的網路。{hint}"
        self.scan_hint.set(hint)
        for key, title in self.scan_titles.items():
            mark = ""
            if key == active:
                mark = "↓ " if reverse else "↑ "
            self.tree.heading(key, text=f"{mark}{title}")
        self.tree.delete(*self.tree.get_children())
        for index, row in enumerate(rows):
            freq = f"{row['freq_mhz']:.0f}" if row["freq_mhz"] else "—"
            rssi = "—" if row["rssi_dbm"] is None else f"{row['rssi_dbm']} dBm"
            quality = "—" if row["signal_percent"] is None else f"{row['signal_percent']}%"
            self.tree.insert(
                "",
                "end",
                values=(
                    row["ssid"] or "（隱藏網路）",
                    row["ap_mac"],
                    rssi,
                    quality,
                    freq,
                    row["phy"],
                ),
                tags=("alternate",) if index % 2 else (),
            )
        return shown

    def _show_scan(self, rows: list[dict]) -> None:
        self.scan_rows = list(rows)
        shown = self._render_scan()
        self.status_var.set(self._scan_status(shown))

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
            self.range_var.set(f"最近 {CHART_SEC} 秒 · 等待訊號資料")
            canvas.create_text(
                left + inner_w / 2,
                top + inner_h / 2,
                text="連線後將顯示訊號趨勢",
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
        return f"傳送 {link.tx_mbps:.0f} / 接收 {link.rx_mbps:.0f} Mbps"

    def close(self) -> None:
        self._remember_layout()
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
