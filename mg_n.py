"""
MG Network Scanner Tool — Enhanced Edition
Features:
  • Dark cyberpunk theme (Kali-inspired)
  • Tabbed interface (Scanner / History / Vulnerabilities / Compare / Settings)
  • Live scan history with timestamps & stats
  • Port vulnerability quick-reference database
  • Host comparison tool (diff two scan results)
  • Terminal-style animated output
  • Export to HTML report
  • Threat intelligence panel (CVSS severity tags per open port)
  • Network topology text map
  • Ping sweep utility
  • Custom NSE script input
  • Sound alert on scan complete (optional)
  • Dark / Light theme toggle
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog, simpledialog
import subprocess
import threading
import json
import base64
import hashlib
import os
import re
import socket
from cryptography.fernet import Fernet
from PIL import Image, ImageTk
import ipaddress
import matplotlib
matplotlib.use("TkAgg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from datetime import datetime
import time

# ─────────────────────────────────────────────
#  COLOUR PALETTE  (dark cyber theme)
# ─────────────────────────────────────────────
DARK_BG       = "#0d1117"
PANEL_BG      = "#161b22"
CARD_BG       = "#1c2128"
BORDER_COL    = "#30363d"
ACCENT_CYAN   = "#58a6ff"
ACCENT_GREEN  = "#3fb950"
ACCENT_ORANGE = "#d29922"
ACCENT_RED    = "#f85149"
ACCENT_PURPLE = "#bc8cff"
TEXT_PRIMARY  = "#e6edf3"
TEXT_MUTED    = "#8b949e"
TEXT_DIM      = "#484f58"
HIGHLIGHT     = "#1f6feb"

# Light theme overrides
LIGHT_BG      = "#f0f4f8"
LIGHT_PANEL   = "#ffffff"
LIGHT_CARD    = "#f8fafc"
LIGHT_BORDER  = "#d0d7de"
LIGHT_TEXT    = "#1f2328"
LIGHT_MUTED   = "#57606a"

# ─────────────────────────────────────────────
#  WELL-KNOWN PORT VULNERABILITY DATABASE
# ─────────────────────────────────────────────
PORT_DB = {
    21:   {"service": "FTP",         "risk": "HIGH",   "cvss": 9.8,  "note": "Anonymous login possible; clear-text credentials"},
    22:   {"service": "SSH",         "risk": "LOW",    "cvss": 3.1,  "note": "Ensure key-based auth; disable root login"},
    23:   {"service": "Telnet",      "risk": "CRITICAL","cvss": 9.8, "note": "Completely unencrypted; replace with SSH"},
    25:   {"service": "SMTP",        "risk": "MEDIUM",  "cvss": 5.3,  "note": "May allow open relay; check SPF/DKIM"},
    53:   {"service": "DNS",         "risk": "MEDIUM",  "cvss": 6.5,  "note": "Zone transfer & amplification attacks"},
    80:   {"service": "HTTP",        "risk": "MEDIUM",  "cvss": 6.1,  "note": "Unencrypted web; redirect to HTTPS"},
    110:  {"service": "POP3",        "risk": "HIGH",    "cvss": 7.5,  "note": "Clear-text email retrieval"},
    143:  {"service": "IMAP",        "risk": "HIGH",    "cvss": 7.5,  "note": "Clear-text email access"},
    443:  {"service": "HTTPS",       "risk": "LOW",     "cvss": 2.6,  "note": "Check TLS version & cipher suites"},
    445:  {"service": "SMB",         "risk": "CRITICAL","cvss": 10.0, "note": "EternalBlue / ransomware vector; patch immediately"},
    1433: {"service": "MSSQL",       "risk": "HIGH",    "cvss": 8.8,  "note": "Database exposure; restrict access"},
    1521: {"service": "Oracle DB",   "risk": "HIGH",    "cvss": 8.8,  "note": "Database exposure; restrict access"},
    3306: {"service": "MySQL",       "risk": "HIGH",    "cvss": 8.1,  "note": "DB open to network; restrict to localhost"},
    3389: {"service": "RDP",         "risk": "CRITICAL","cvss": 9.8,  "note": "BlueKeep & DejaBlue; enable NLA, patch OS"},
    5432: {"service": "PostgreSQL",  "risk": "HIGH",    "cvss": 8.1,  "note": "DB open to network; restrict to localhost"},
    5900: {"service": "VNC",         "risk": "HIGH",    "cvss": 8.8,  "note": "Remote desktop; often weak password"},
    6379: {"service": "Redis",       "risk": "CRITICAL","cvss": 10.0, "note": "Unauthenticated by default; severe RCE risk"},
    8080: {"service": "HTTP Alt",    "risk": "MEDIUM",  "cvss": 5.3,  "note": "Dev server exposed; check auth"},
    8443: {"service": "HTTPS Alt",   "risk": "LOW",     "cvss": 2.6,  "note": "Check TLS version & cipher suites"},
    9200: {"service": "Elasticsearch","risk": "CRITICAL","cvss": 9.8, "note": "Unauthenticated DB; massive data leak risk"},
    27017:{"service": "MongoDB",     "risk": "CRITICAL","cvss": 9.8,  "note": "Unauthenticated DB; massive data leak risk"},
}

RISK_COLORS = {
    "CRITICAL": ACCENT_RED,
    "HIGH":     ACCENT_ORANGE,
    "MEDIUM":   ACCENT_CYAN,
    "LOW":      ACCENT_GREEN,
    "INFO":     TEXT_MUTED,
}

# ─────────────────────────────────────────────
#  SCAN HISTORY  (in-memory)
# ─────────────────────────────────────────────
scan_history = []   # list of dicts: {timestamp, target, command, output, duration, open_count}

# ─────────────────────────────────────────────
#  THEME STATE
# ─────────────────────────────────────────────
current_theme = {"dark": True}

# ─────────────────────────────────────────────
#  APP WINDOW
# ─────────────────────────────────────────────
app = tk.Tk()
app.title("MG Network Scanner  ·  Elite Edition")
app.geometry("1280x900")
app.configure(bg=DARK_BG)
app.minsize(1000, 720)

# ─────────────────────────────────────────────
#  CUSTOM FONT SETUP
# ─────────────────────────────────────────────
FONT_TITLE    = ("Courier New", 20, "bold")
FONT_SUBTITLE = ("Courier New", 10, "italic")
FONT_LABEL    = ("Courier New", 10)
FONT_BUTTON   = ("Courier New", 10, "bold")
FONT_MONO     = ("Courier New", 10)
FONT_SMALL    = ("Courier New", 9)
FONT_BIG      = ("Courier New", 14, "bold")

# ─────────────────────────────────────────────
#  STYLE  (ttk)
# ─────────────────────────────────────────────
style = ttk.Style()
try:
    style.theme_use("clam")
except Exception:
    pass

def apply_dark_theme():
    app.configure(bg=DARK_BG)
    style.configure(".",              background=DARK_BG,  foreground=TEXT_PRIMARY, font=FONT_LABEL,
                    fieldbackground=CARD_BG, selectbackground=HIGHLIGHT, selectforeground=TEXT_PRIMARY,
                    bordercolor=BORDER_COL, troughcolor=PANEL_BG, lightcolor=BORDER_COL, darkcolor=BORDER_COL)
    style.configure("TFrame",         background=DARK_BG)
    style.configure("Card.TFrame",    background=CARD_BG,  relief="flat")
    style.configure("TLabel",         background=DARK_BG,  foreground=TEXT_PRIMARY, font=FONT_LABEL)
    style.configure("Muted.TLabel",   background=DARK_BG,  foreground=TEXT_MUTED,   font=FONT_SMALL)
    style.configure("Title.TLabel",   background=DARK_BG,  foreground=ACCENT_CYAN,  font=FONT_TITLE)
    style.configure("Sub.TLabel",     background=DARK_BG,  foreground=TEXT_MUTED,   font=FONT_SUBTITLE)
    style.configure("TLabelframe",    background=DARK_BG,  foreground=ACCENT_CYAN,  font=("Courier New", 10, "bold"),
                    bordercolor=BORDER_COL)
    style.configure("TLabelframe.Label", background=DARK_BG, foreground=ACCENT_CYAN, font=("Courier New", 10, "bold"))
    style.configure("TNotebook",      background=PANEL_BG, bordercolor=BORDER_COL, tabmargins=[2,2,2,0])
    style.configure("TNotebook.Tab",  background=CARD_BG,  foreground=TEXT_MUTED,   font=FONT_LABEL,
                    padding=[14, 6])
    style.map("TNotebook.Tab",
              background=[("selected", PANEL_BG)],
              foreground=[("selected", ACCENT_CYAN)])
    style.configure("TButton",        background=CARD_BG,  foreground=TEXT_PRIMARY, font=FONT_BUTTON,
                    padding=[8, 4], bordercolor=BORDER_COL, relief="flat")
    style.map("TButton",
              background=[("active", HIGHLIGHT), ("pressed", DARK_BG)],
              foreground=[("active", TEXT_PRIMARY)])
    style.configure("Accent.TButton", background=HIGHLIGHT, foreground=TEXT_PRIMARY, font=FONT_BUTTON,
                    padding=[8, 4], bordercolor=HIGHLIGHT, relief="flat")
    style.map("Accent.TButton",
              background=[("active", ACCENT_CYAN)],
              foreground=[("active", DARK_BG)])
    style.configure("Danger.TButton", background="#4d1919", foreground=ACCENT_RED, font=FONT_BUTTON,
                    padding=[8, 4], bordercolor=ACCENT_RED, relief="flat")
    style.configure("TCheckbutton",   background=DARK_BG,  foreground=TEXT_PRIMARY, font=FONT_SMALL,
                    indicatorcolor=CARD_BG)
    style.configure("TCombobox",      fieldbackground=CARD_BG, background=CARD_BG, foreground=TEXT_PRIMARY,
                    selectbackground=HIGHLIGHT, font=FONT_MONO)
    style.configure("TEntry",         fieldbackground=CARD_BG, foreground=TEXT_PRIMARY, font=FONT_MONO,
                    insertcolor=ACCENT_CYAN)
    style.configure("Horizontal.TProgressbar", troughcolor=CARD_BG, background=ACCENT_CYAN,
                    bordercolor=BORDER_COL, lightcolor=ACCENT_CYAN, darkcolor=ACCENT_CYAN)
    style.configure("TScrollbar",     background=PANEL_BG, troughcolor=CARD_BG,
                    bordercolor=BORDER_COL, arrowcolor=TEXT_MUTED)

apply_dark_theme()

# ─────────────────────────────────────────────
#  HEADER
# ─────────────────────────────────────────────
header_frame = tk.Frame(app, bg=PANEL_BG, height=90)
header_frame.pack(fill=tk.X, side=tk.TOP)
header_frame.pack_propagate(False)

# Logo (left)
try:
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "MG.png")
    logo_img  = Image.open(logo_path).resize((64, 64), Image.Resampling.LANCZOS)
    logo_photo = ImageTk.PhotoImage(logo_img)
    logo_lbl = tk.Label(header_frame, image=logo_photo, bg=PANEL_BG)
    logo_lbl.image = logo_photo
    logo_lbl.pack(side=tk.LEFT, padx=(16, 8), pady=12)
except Exception:
    pass

# Titles (centre)
title_centre = tk.Frame(header_frame, bg=PANEL_BG)
title_centre.pack(side=tk.LEFT, pady=10)
tk.Label(title_centre, text="◈  MG  NETWORK  SCANNER", bg=PANEL_BG,
         fg=ACCENT_CYAN, font=("Courier New", 20, "bold")).pack(anchor="w")
tk.Label(title_centre, text="Elite Edition  ·  Advanced Nmap Frontend  ·  Threat Intelligence  ·  Analytics",
         bg=PANEL_BG, fg=TEXT_MUTED, font=("Courier New", 9, "italic")).pack(anchor="w")

# Status pill (right)
status_frame = tk.Frame(header_frame, bg=PANEL_BG)
status_frame.pack(side=tk.RIGHT, padx=16)
status_dot  = tk.Label(status_frame, text="●", bg=PANEL_BG, fg=ACCENT_GREEN, font=("Courier New", 14))
status_dot.pack(side=tk.LEFT)
status_label = tk.Label(status_frame, text="IDLE", bg=PANEL_BG, fg=TEXT_MUTED, font=("Courier New", 9, "bold"))
status_label.pack(side=tk.LEFT, padx=4)

# Separator line
sep = tk.Frame(app, bg=BORDER_COL, height=1)
sep.pack(fill=tk.X)

# ─────────────────────────────────────────────
#  NOTEBOOK  (main tabs)
# ─────────────────────────────────────────────
notebook = ttk.Notebook(app)
notebook.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

tab_scanner  = ttk.Frame(notebook, style="TFrame")
tab_history  = ttk.Frame(notebook, style="TFrame")
tab_vulns    = ttk.Frame(notebook, style="TFrame")
tab_compare  = ttk.Frame(notebook, style="TFrame")
tab_tools    = ttk.Frame(notebook, style="TFrame")
tab_ai       = ttk.Frame(notebook, style="TFrame")

notebook.add(tab_scanner, text="  ⎇  SCANNER  ")
notebook.add(tab_history, text="  ◷  HISTORY  ")
notebook.add(tab_vulns,   text="  ⚑  VULNERABILITIES  ")
notebook.add(tab_compare, text="  ⇄  COMPARE  ")
notebook.add(tab_tools,   text="  ⚙  TOOLS  ")
notebook.add(tab_ai,      text="  ✦  AI AGENT  ")


# ══════════════════════════════════════════════
#  TAB 1 — SCANNER
# ══════════════════════════════════════════════

# Left config panel + Right output panel
scanner_pane = tk.PanedWindow(tab_scanner, orient=tk.HORIZONTAL,
                               bg=DARK_BG, sashwidth=4, sashrelief="flat")
scanner_pane.pack(fill=tk.BOTH, expand=True)

left_panel  = tk.Frame(scanner_pane, bg=DARK_BG, width=440)
right_panel = tk.Frame(scanner_pane, bg=DARK_BG)
scanner_pane.add(left_panel,  minsize=380)
scanner_pane.add(right_panel, minsize=400)

# ── LEFT: CONFIGURATION ──────────────────────

left_scroll_canvas = tk.Canvas(left_panel, bg=DARK_BG, highlightthickness=0)
left_scroll_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
left_vsb = ttk.Scrollbar(left_panel, orient="vertical", command=left_scroll_canvas.yview)
left_vsb.pack(side=tk.RIGHT, fill=tk.Y)
left_scroll_canvas.configure(yscrollcommand=left_vsb.set)

left_inner = tk.Frame(left_scroll_canvas, bg=DARK_BG)
left_inner_id = left_scroll_canvas.create_window((0, 0), window=left_inner, anchor="nw")

def _on_left_configure(event):
    left_scroll_canvas.configure(scrollregion=left_scroll_canvas.bbox("all"))
    left_scroll_canvas.itemconfig(left_inner_id, width=event.width)

left_inner.bind("<Configure>", _on_left_configure)
left_scroll_canvas.bind("<Configure>", lambda e: left_scroll_canvas.itemconfig(left_inner_id, width=e.width))

def _card(parent, title, pady_top=8):
    """Utility: create a visually styled card frame."""
    wrapper = tk.Frame(parent, bg=BORDER_COL, padx=1, pady=1)
    wrapper.pack(fill=tk.X, padx=10, pady=(pady_top, 0))
    # Title bar
    title_bar = tk.Frame(wrapper, bg=PANEL_BG, pady=5)
    title_bar.pack(fill=tk.X)
    tk.Label(title_bar, text=f"  {title}", bg=PANEL_BG, fg=ACCENT_CYAN,
             font=("Courier New", 9, "bold")).pack(side=tk.LEFT, padx=6)
    # Content area
    inner = tk.Frame(wrapper, bg=CARD_BG, padx=10, pady=10)
    inner.pack(fill=tk.X)
    inner.columnconfigure(1, weight=1)
    return inner

def _row(parent, label_text, widget_factory, row, **kwargs):
    """Utility: label + widget in a grid row."""
    lbl = tk.Label(parent, text=label_text, bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL, anchor="w")
    lbl.grid(row=row, column=0, sticky="w", padx=(0, 8), pady=3)
    w = widget_factory(parent, **kwargs)
    w.grid(row=row, column=1, sticky="ew", pady=3)
    parent.columnconfigure(1, weight=1)
    return w

# ── Card: Target ──
c_target = _card(left_inner, "TARGET", pady_top=12)
tk.Label(c_target, text="Host / IP / CIDR Range", bg=CARD_BG, fg=TEXT_MUTED,
         font=FONT_SMALL).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0,2))
target_entry = tk.Entry(c_target, bg=PANEL_BG, fg=ACCENT_CYAN, font=("Courier New", 11, "bold"),
                        insertbackground=ACCENT_CYAN, relief="flat",
                        highlightthickness=1, highlightcolor=ACCENT_CYAN,
                        highlightbackground=BORDER_COL)
target_entry.grid(row=1, column=0, columnspan=2, sticky="ew", pady=4)
target_entry.insert(0, "192.168.1.0/24")
c_target.columnconfigure(0, weight=1)

# Quick target buttons
qt_frame = tk.Frame(c_target, bg=CARD_BG)
qt_frame.grid(row=2, column=0, columnspan=2, sticky="w", pady=(2,0))
for lbl, val in [("localhost", "127.0.0.1"), ("LAN /24", "192.168.1.0/24"), ("LAN /16", "10.0.0.0/16")]:
    b = tk.Button(qt_frame, text=lbl, bg=PANEL_BG, fg=TEXT_MUTED, font=FONT_SMALL,
                  relief="flat", cursor="hand2", padx=6, pady=2, bd=0,
                  command=lambda v=val: (target_entry.delete(0, tk.END), target_entry.insert(0, v)))
    b.pack(side=tk.LEFT, padx=(0, 4))

# ── Card: Scan Profile ──
c_profile = _card(left_inner, "SCAN PROFILE")
scan_type_var = tk.StringVar(value="-sS (Stealth SYN)")
intensity_var  = tk.StringVar(value="-T4 (Aggressive)")
port_range_var = tk.StringVar(value="")

def _combo(parent, var, values, **kwargs):
    cb = ttk.Combobox(parent, textvariable=var, values=values, state="readonly", width=0, font=FONT_SMALL)
    return cb

r0 = _row(c_profile, "Scan Type", lambda p, **k: _combo(p, scan_type_var,
    ["-sT (TCP Connect)", "-sS (Stealth SYN)", "-sU (UDP Scan)", "-sA (ACK)", "-sW (Window)", "-sN (Null)"], **k), 0)
r1 = _row(c_profile, "Intensity", lambda p, **k: _combo(p, intensity_var,
    ["-T0 (Paranoid)", "-T1 (Sneaky)", "-T2 (Polite)", "-T3 (Normal)", "-T4 (Aggressive)", "-T5 (Insane)"], **k), 1)

tk.Label(c_profile, text="Port Range", bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL).grid(row=2, column=0, sticky="w", pady=3)
port_range_entry = tk.Entry(c_profile, textvariable=port_range_var, bg=PANEL_BG, fg=TEXT_PRIMARY,
                             font=FONT_MONO, relief="flat", highlightthickness=1,
                             highlightcolor=BORDER_COL, highlightbackground=BORDER_COL,
                             insertbackground=ACCENT_CYAN)
port_range_entry.grid(row=2, column=1, sticky="ew", pady=3)
port_range_entry.insert(0, "1-1000")

tk.Label(c_profile, text="Custom Args", bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL).grid(row=3, column=0, sticky="w", pady=3)
custom_args_entry = tk.Entry(c_profile, bg=PANEL_BG, fg=TEXT_PRIMARY, font=FONT_MONO, relief="flat",
                              highlightthickness=1, highlightcolor=BORDER_COL,
                              highlightbackground=BORDER_COL, insertbackground=ACCENT_CYAN)
custom_args_entry.grid(row=3, column=1, sticky="ew", pady=3)

tk.Label(c_profile, text="NSE Script(s)", bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL).grid(row=4, column=0, sticky="w", pady=3)
nse_custom_entry = tk.Entry(c_profile, bg=PANEL_BG, fg=ACCENT_PURPLE, font=FONT_MONO, relief="flat",
                             highlightthickness=1, highlightcolor=BORDER_COL,
                             highlightbackground=BORDER_COL, insertbackground=ACCENT_CYAN)
nse_custom_entry.grid(row=4, column=1, sticky="ew", pady=3)
nse_custom_entry.insert(0, "e.g. vuln,exploit")

# ── Card: Options ──
c_opts = _card(left_inner, "NMAP OPTIONS")

service_detect_var  = tk.BooleanVar(value=True)
os_detect_var       = tk.BooleanVar(value=False)
skip_discovery_var  = tk.BooleanVar(value=False)
top_ports_var       = tk.BooleanVar(value=False)
verbose_var         = tk.BooleanVar(value=True)
dns_disable_var     = tk.BooleanVar(value=False)
ipv6_var            = tk.BooleanVar(value=False)
traceroute_var      = tk.BooleanVar(value=False)
script_default_var  = tk.BooleanVar(value=True)
script_safe_var     = tk.BooleanVar(value=False)
script_vuln_var     = tk.BooleanVar(value=False)
aggressive_var      = tk.BooleanVar(value=False)
auto_save_var       = tk.BooleanVar(value=False)
sound_alert_var     = tk.BooleanVar(value=False)

opts_data = [
    ("Service Detection  (-sV)",  service_detect_var),
    ("OS Detection  (-O)",         os_detect_var),
    ("Skip Host Discovery  (-Pn)", skip_discovery_var),
    ("Top 100 Ports  (--top-ports)", top_ports_var),
    ("Verbose  (-v)",              verbose_var),
    ("Disable DNS  (-n)",          dns_disable_var),
    ("IPv6  (-6)",                 ipv6_var),
    ("Traceroute  (--traceroute)", traceroute_var),
    ("NSE: default",               script_default_var),
    ("NSE: safe",                  script_safe_var),
    ("NSE: vuln  ⚠",               script_vuln_var),
    ("Aggressive  (-A)",           aggressive_var),
    ("Auto-Save results",          auto_save_var),
    ("Sound alert on complete",    sound_alert_var),
]

opts_grid = tk.Frame(c_opts, bg=CARD_BG)
opts_grid.pack(fill=tk.X)
for idx, (txt, var) in enumerate(opts_data):
    cb = tk.Checkbutton(opts_grid, text=txt, variable=var,
                        bg=CARD_BG, fg=TEXT_PRIMARY,
                        activebackground=CARD_BG, activeforeground=ACCENT_CYAN,
                        selectcolor=PANEL_BG, font=FONT_SMALL,
                        highlightthickness=0, cursor="hand2",
                        anchor="w")
    cb.pack(fill=tk.X, padx=4, pady=1)

# ── Card: Periodic Scan ──
c_period = _card(left_inner, "PERIODIC SCAN")
period_var = tk.StringVar(value="Disabled")
tk.Label(c_period, text="Schedule", bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL).grid(row=0, column=0, sticky="w", pady=3)
period_combo = ttk.Combobox(c_period, textvariable=period_var,
                             values=["Disabled", "Every 5 min (debug)", "Hourly", "Daily", "Weekly"],
                             state="readonly", width=0, font=FONT_SMALL)
period_combo.grid(row=0, column=1, sticky="ew", pady=3)
c_period.columnconfigure(1, weight=1)

# ── Card: Presets & Run ──
c_run = _card(left_inner, "RUN", pady_top=6)

presets_row = tk.Frame(c_run, bg=CARD_BG)
presets_row.pack(fill=tk.X, pady=(0, 6))

def _btn(parent, text, cmd, style_="normal", side=tk.LEFT, padx=4, pady=2):
    colors = {
        "normal":  (PANEL_BG, TEXT_PRIMARY, BORDER_COL),
        "accent":  (HIGHLIGHT, TEXT_PRIMARY, HIGHLIGHT),
        "danger":  ("#4d1919", ACCENT_RED,    ACCENT_RED),
        "success": ("#0d2b1a", ACCENT_GREEN,  ACCENT_GREEN),
        "warn":    ("#2b2200", ACCENT_ORANGE, ACCENT_ORANGE),
    }
    bg, fg, border = colors.get(style_, colors["normal"])
    b = tk.Button(parent, text=text, command=cmd,
                  bg=bg, fg=fg, activebackground=HIGHLIGHT, activeforeground=TEXT_PRIMARY,
                  font=FONT_BUTTON, relief="flat", cursor="hand2",
                  padx=8, pady=4, bd=0,
                  highlightthickness=1, highlightbackground=border, highlightcolor=border)
    b.pack(side=side, padx=padx, pady=pady)
    return b

_btn(presets_row, "⚡ Quick",   lambda: quick_scan_preset(), style_="warn")
_btn(presets_row, "🔬 Full",    lambda: full_scan_preset(),  style_="warn")
_btn(presets_row, "🌐 Stealth", lambda: stealth_preset(),    style_="warn")
_btn(presets_row, "☁ Ping",    lambda: ping_preset(),       style_="warn")

run_frame = tk.Frame(c_run, bg=CARD_BG)
run_frame.pack(fill=tk.X)

run_button = tk.Button(run_frame, text="▶  LAUNCH SCAN", command=lambda: run_nmap(),
                        bg=HIGHLIGHT, fg=TEXT_PRIMARY, activebackground=ACCENT_CYAN,
                        activeforeground=DARK_BG, font=("Courier New", 12, "bold"),
                        relief="flat", cursor="hand2", padx=12, pady=8, bd=0,
                        highlightthickness=1, highlightbackground=ACCENT_CYAN)
run_button.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

stop_button = tk.Button(run_frame, text="■  STOP", command=lambda: stop_scan(),
                         bg="#4d1919", fg=ACCENT_RED, activebackground=ACCENT_RED,
                         activeforeground=DARK_BG, font=FONT_BUTTON,
                         relief="flat", cursor="hand2", padx=8, pady=8, bd=0,
                         highlightthickness=1, highlightbackground=ACCENT_RED)
stop_button.pack(side=tk.LEFT)

progress_bar = ttk.Progressbar(c_run, mode="indeterminate", style="Horizontal.TProgressbar")
progress_bar.pack(fill=tk.X, pady=(6, 0))

elapsed_label = tk.Label(c_run, text="", bg=CARD_BG, fg=TEXT_DIM, font=FONT_SMALL)
elapsed_label.pack(anchor="e", pady=2)

# ── RIGHT: OUTPUT ─────────────────────────────

out_top = tk.Frame(right_panel, bg=DARK_BG)
out_top.pack(fill=tk.X, padx=8, pady=(8, 2))

tk.Label(out_top, text="TERMINAL OUTPUT", bg=DARK_BG, fg=ACCENT_CYAN,
         font=("Courier New", 9, "bold")).pack(side=tk.LEFT)

out_actions = tk.Frame(out_top, bg=DARK_BG)
out_actions.pack(side=tk.RIGHT)
_btn(out_actions, "Save .txt",  lambda: save_results(file_format="txt"), style_="normal", side=tk.LEFT, padx=2)
_btn(out_actions, "Save .json", lambda: save_results(file_format="json"), style_="normal", side=tk.LEFT, padx=2)
_btn(out_actions, "HTML Report",lambda: export_html_report(), style_="accent", side=tk.LEFT, padx=2)
_btn(out_actions, "Analyze ◈",  lambda: analyze_results(), style_="success", side=tk.LEFT, padx=2)
_btn(out_actions, "Clear",      lambda: result_text.delete(1.0, tk.END), style_="danger", side=tk.LEFT, padx=2)

result_text = tk.Text(right_panel, bg="#090d12", fg=ACCENT_GREEN, font=("Courier New", 10),
                       insertbackground=ACCENT_CYAN, relief="flat", wrap=tk.WORD,
                       highlightthickness=1, highlightbackground=BORDER_COL,
                       selectbackground=HIGHLIGHT, selectforeground=TEXT_PRIMARY,
                       spacing3=2)
result_text.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 4))

# Syntax highlighting tags
result_text.tag_configure("open_port",  foreground=ACCENT_GREEN,  font=("Courier New", 10, "bold"))
result_text.tag_configure("closed",     foreground=TEXT_DIM)
result_text.tag_configure("filtered",   foreground=ACCENT_ORANGE)
result_text.tag_configure("host_line",  foreground=ACCENT_CYAN,   font=("Courier New", 10, "bold"))
result_text.tag_configure("banner",     foreground=ACCENT_PURPLE)
result_text.tag_configure("error_line", foreground=ACCENT_RED)
result_text.tag_configure("comment",    foreground=TEXT_MUTED,    font=("Courier New", 10, "italic"))

# Log strip at bottom
log_frame = tk.Frame(right_panel, bg=PANEL_BG, height=120)
log_frame.pack(fill=tk.X, padx=8, pady=(0, 8))
log_frame.pack_propagate(False)
tk.Label(log_frame, text="LOG", bg=PANEL_BG, fg=TEXT_DIM, font=FONT_SMALL).pack(anchor="nw", padx=6, pady=2)
log_text = tk.Text(log_frame, bg=PANEL_BG, fg=TEXT_MUTED, font=("Courier New", 8),
                    relief="flat", wrap=tk.WORD, highlightthickness=0)
log_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 4))

def _log(msg: str, color=None):
    ts = datetime.now().strftime("%H:%M:%S")
    log_text.insert(tk.END, f"[{ts}] {msg}\n")
    log_text.see(tk.END)

# ══════════════════════════════════════════════
#  TAB 2 — HISTORY
# ══════════════════════════════════════════════

hist_top = tk.Frame(tab_history, bg=DARK_BG)
hist_top.pack(fill=tk.X, padx=10, pady=8)
tk.Label(hist_top, text="SCAN HISTORY", bg=DARK_BG, fg=ACCENT_CYAN,
         font=("Courier New", 12, "bold")).pack(side=tk.LEFT)
_btn(hist_top, "Export History JSON", lambda: export_history_json(), style_="accent", side=tk.RIGHT, padx=0)
_btn(hist_top, "Clear History",       lambda: clear_history(), style_="danger", side=tk.RIGHT, padx=6)

# History list (Treeview)
hist_cols = ("timestamp", "target", "duration", "open_ports", "status")
history_tree = ttk.Treeview(tab_history, columns=hist_cols, show="headings", height=8)

style.configure("Treeview", background=CARD_BG, foreground=TEXT_PRIMARY,
                fieldbackground=CARD_BG, font=FONT_SMALL, rowheight=24)
style.configure("Treeview.Heading", background=PANEL_BG, foreground=ACCENT_CYAN,
                font=("Courier New", 9, "bold"), relief="flat")
style.map("Treeview", background=[("selected", HIGHLIGHT)])

for col, w, txt in [("timestamp",200,"TIMESTAMP"),("target",200,"TARGET"),
                     ("duration",100,"DURATION"),("open_ports",100,"OPEN PORTS"),("status",100,"STATUS")]:
    history_tree.heading(col, text=txt)
    history_tree.column(col,  width=w, minwidth=60)

history_tree.pack(fill=tk.X, padx=10, pady=(0, 6))

# Detail view
hist_detail_lbl = tk.Label(tab_history, text="SELECT A SCAN TO VIEW DETAILS",
                             bg=DARK_BG, fg=TEXT_DIM, font=FONT_SMALL)
hist_detail_lbl.pack(anchor="w", padx=12)

hist_detail_text = scrolledtext.ScrolledText(tab_history, bg="#090d12", fg=ACCENT_GREEN,
                                              font=("Courier New", 9), relief="flat",
                                              highlightthickness=1, highlightbackground=BORDER_COL)
hist_detail_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(2, 10))

def _on_history_select(event):
    sel = history_tree.selection()
    if not sel:
        return
    idx = history_tree.index(sel[0])
    entry = scan_history[idx]
    hist_detail_lbl.config(text=f"Target: {entry['target']}  ·  {entry['timestamp']}")
    hist_detail_text.delete(1.0, tk.END)
    hist_detail_text.insert(tk.END, entry["output"])

history_tree.bind("<<TreeviewSelect>>", _on_history_select)

def refresh_history_tree():
    history_tree.delete(*history_tree.get_children())
    for e in reversed(scan_history):
        status = "✓ OK" if e.get("rc", 0) == 0 else "✗ ERR"
        history_tree.insert("", "end", values=(
            e["timestamp"], e["target"],
            f"{e['duration']:.1f}s", e["open_count"], status))

def clear_history():
    if messagebox.askyesno("Confirm", "Clear all scan history?"):
        scan_history.clear()
        refresh_history_tree()
        hist_detail_text.delete(1.0, tk.END)

def export_history_json():
    if not scan_history:
        messagebox.showwarning("Empty", "No history to export.")
        return
    f = filedialog.asksaveasfilename(defaultextension=".json",
                                      filetypes=[("JSON", "*.json")])
    if f:
        with open(f, "w") as fh:
            json.dump(scan_history, fh, indent=2)
        messagebox.showinfo("Saved", f"History exported to:\n{f}")

# ══════════════════════════════════════════════
#  TAB 3 — VULNERABILITIES
# ══════════════════════════════════════════════

vuln_top = tk.Frame(tab_vulns, bg=DARK_BG)
vuln_top.pack(fill=tk.X, padx=10, pady=8)
tk.Label(vuln_top, text="PORT VULNERABILITY DATABASE", bg=DARK_BG, fg=ACCENT_CYAN,
         font=("Courier New", 12, "bold")).pack(side=tk.LEFT)

vuln_search_var = tk.StringVar()
tk.Label(vuln_top, text="Search:", bg=DARK_BG, fg=TEXT_MUTED, font=FONT_SMALL).pack(side=tk.RIGHT, padx=(6,2))
vuln_search_entry = tk.Entry(vuln_top, textvariable=vuln_search_var, bg=PANEL_BG, fg=TEXT_PRIMARY,
                              font=FONT_MONO, relief="flat", width=16,
                              highlightthickness=1, highlightcolor=ACCENT_CYAN,
                              highlightbackground=BORDER_COL, insertbackground=ACCENT_CYAN)
vuln_search_entry.pack(side=tk.RIGHT)

vuln_cols = ("port", "service", "risk", "cvss", "note")
vuln_tree = ttk.Treeview(tab_vulns, columns=vuln_cols, show="headings", height=16)
for col, w, txt in [("port",70,"PORT"),("service",130,"SERVICE"),
                     ("risk",90,"RISK"),("cvss",60,"CVSS"),("note",400,"NOTES")]:
    vuln_tree.heading(col, text=txt)
    vuln_tree.column(col,  width=w, minwidth=40)

vuln_tree.tag_configure("CRITICAL", foreground=ACCENT_RED,    background=CARD_BG)
vuln_tree.tag_configure("HIGH",     foreground=ACCENT_ORANGE, background=CARD_BG)
vuln_tree.tag_configure("MEDIUM",   foreground=ACCENT_CYAN,   background=CARD_BG)
vuln_tree.tag_configure("LOW",      foreground=ACCENT_GREEN,  background=CARD_BG)
vuln_tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)

def populate_vuln_tree(filter_text=""):
    vuln_tree.delete(*vuln_tree.get_children())
    ft = filter_text.lower()
    for port, info in sorted(PORT_DB.items()):
        if ft and ft not in str(port) and ft not in info["service"].lower() and ft not in info["risk"].lower():
            continue
        vuln_tree.insert("", "end", values=(port, info["service"], info["risk"], f'{info["cvss"]:.1f}', info["note"]),
                          tags=(info["risk"],))

populate_vuln_tree()

def _on_vuln_search(*_):
    populate_vuln_tree(vuln_search_var.get())

vuln_search_var.trace("w", _on_vuln_search)

# Scan-result threat analysis panel
tk.Label(tab_vulns, text="THREAT ANALYSIS  —  ports found in last scan",
         bg=DARK_BG, fg=TEXT_MUTED, font=("Courier New", 9, "bold")).pack(anchor="w", padx=12, pady=(8,2))
threat_text = scrolledtext.ScrolledText(tab_vulns, bg=CARD_BG, fg=TEXT_PRIMARY, font=FONT_SMALL,
                                         height=8, relief="flat",
                                         highlightthickness=1, highlightbackground=BORDER_COL)
threat_text.pack(fill=tk.X, padx=10, pady=(0, 10))
threat_text.tag_configure("CRITICAL", foreground=ACCENT_RED,    font=("Courier New", 9, "bold"))
threat_text.tag_configure("HIGH",     foreground=ACCENT_ORANGE, font=("Courier New", 9, "bold"))
threat_text.tag_configure("MEDIUM",   foreground=ACCENT_CYAN)
threat_text.tag_configure("LOW",      foreground=ACCENT_GREEN)

def run_threat_analysis(output: str):
    """Parse scan output and match open ports against PORT_DB."""
    threat_text.delete(1.0, tk.END)
    # Match lines like: 22/tcp   open  ssh
    pattern = re.compile(r"(\d+)/\w+\s+open\s+([\w\-\.]+)", re.IGNORECASE)
    found = pattern.findall(output)
    if not found:
        threat_text.insert(tk.END, "No open ports detected in output.\n", "LOW")
        return
    threat_text.insert(tk.END, f"{'PORT':<8}{'SERVICE':<16}{'RISK':<12}{'CVSS':<8}NOTES\n")
    threat_text.insert(tk.END, "─" * 70 + "\n")
    for port_str, svc in found:
        port = int(port_str)
        if port in PORT_DB:
            info = PORT_DB[port]
            line = f"{port:<8}{info['service']:<16}{info['risk']:<12}{info['cvss']:<8.1f}{info['note']}\n"
            threat_text.insert(tk.END, line, info["risk"])
        else:
            threat_text.insert(tk.END, f"{port:<8}{svc:<16}{'INFO':<12}{'N/A':<8}No known vulnerability data\n", "LOW")

# ══════════════════════════════════════════════
#  TAB 4 — COMPARE
# ══════════════════════════════════════════════

tk.Label(tab_compare, text="SCAN COMPARISON  —  paste two scan outputs below",
         bg=DARK_BG, fg=ACCENT_CYAN, font=("Courier New", 12, "bold")).pack(anchor="w", padx=12, pady=(8,4))

compare_pane = tk.PanedWindow(tab_compare, orient=tk.HORIZONTAL, bg=DARK_BG, sashwidth=4)
compare_pane.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)

cmp_left_frame  = tk.Frame(compare_pane, bg=DARK_BG)
cmp_right_frame = tk.Frame(compare_pane, bg=DARK_BG)
compare_pane.add(cmp_left_frame)
compare_pane.add(cmp_right_frame)

for frame, lbl in [(cmp_left_frame, "Scan A"), (cmp_right_frame, "Scan B")]:
    tk.Label(frame, text=lbl, bg=DARK_BG, fg=TEXT_MUTED, font=("Courier New", 9, "bold")).pack(anchor="w")
    t = scrolledtext.ScrolledText(frame, bg=CARD_BG, fg=TEXT_PRIMARY, font=("Courier New", 9),
                                   relief="flat", highlightthickness=1, highlightbackground=BORDER_COL)
    t.pack(fill=tk.BOTH, expand=True)
    if frame == cmp_left_frame:
        cmp_text_a = t
    else:
        cmp_text_b = t

cmp_result_frame = tk.Frame(tab_compare, bg=DARK_BG)
cmp_result_frame.pack(fill=tk.X, padx=10, pady=4)

_btn(cmp_result_frame, "▶  COMPARE NOW", lambda: do_compare(), style_="accent", side=tk.LEFT, padx=0)
_btn(cmp_result_frame, "Load Scan A from History", lambda: load_compare_from_history("a"), style_="normal", side=tk.LEFT, padx=8)
_btn(cmp_result_frame, "Load Scan B from History", lambda: load_compare_from_history("b"), style_="normal", side=tk.LEFT, padx=0)

cmp_diff_text = scrolledtext.ScrolledText(tab_compare, bg="#090d12", fg=TEXT_PRIMARY, font=FONT_SMALL,
                                           height=10, relief="flat",
                                           highlightthickness=1, highlightbackground=BORDER_COL)
cmp_diff_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4, 10))
cmp_diff_text.tag_configure("added",   foreground=ACCENT_GREEN)
cmp_diff_text.tag_configure("removed", foreground=ACCENT_RED)
cmp_diff_text.tag_configure("same",    foreground=TEXT_DIM)
cmp_diff_text.tag_configure("header",  foreground=ACCENT_CYAN, font=("Courier New", 9, "bold"))

def _extract_ports(text: str):
    pattern = re.compile(r"(\d+)/\w+\s+open\s+([\w\-\.]+)", re.IGNORECASE)
    return {int(m.group(1)): m.group(2) for m in pattern.finditer(text)}

def do_compare():
    a = cmp_text_a.get(1.0, tk.END)
    b = cmp_text_b.get(1.0, tk.END)
    ports_a = _extract_ports(a)
    ports_b = _extract_ports(b)
    cmp_diff_text.delete(1.0, tk.END)
    cmp_diff_text.insert(tk.END, "COMPARISON RESULT\n", "header")
    cmp_diff_text.insert(tk.END, "─" * 60 + "\n", "header")

    all_ports = sorted(set(ports_a) | set(ports_b))
    new_ports     = [p for p in all_ports if p in ports_b and p not in ports_a]
    closed_ports  = [p for p in all_ports if p in ports_a and p not in ports_b]
    same_ports    = [p for p in all_ports if p in ports_a and p in ports_b]

    cmp_diff_text.insert(tk.END, f"\n  + NEW ports in Scan B ({len(new_ports)}):\n", "added")
    for p in new_ports:
        info = PORT_DB.get(p, {})
        risk = info.get("risk", "UNKNOWN")
        cmp_diff_text.insert(tk.END, f"      {p}/tcp  {ports_b[p]:<20} [{risk}]\n", "added")

    cmp_diff_text.insert(tk.END, f"\n  - CLOSED ports (in A not B) ({len(closed_ports)}):\n", "removed")
    for p in closed_ports:
        cmp_diff_text.insert(tk.END, f"      {p}/tcp  {ports_a[p]}\n", "removed")

    cmp_diff_text.insert(tk.END, f"\n  = UNCHANGED ({len(same_ports)} open in both):\n", "same")
    for p in same_ports:
        cmp_diff_text.insert(tk.END, f"      {p}/tcp  {ports_a[p]}\n", "same")

def load_compare_from_history(slot: str):
    if not scan_history:
        messagebox.showinfo("Empty", "No history entries yet.")
        return
    # Let user pick from a simple dialog
    items = [f"{e['timestamp']}  {e['target']}" for e in reversed(scan_history)]
    win = tk.Toplevel(app)
    win.title("Select Scan")
    win.configure(bg=DARK_BG)
    lb = tk.Listbox(win, bg=CARD_BG, fg=TEXT_PRIMARY, font=FONT_SMALL, width=60, height=15,
                    selectbackground=HIGHLIGHT)
    lb.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    for it in items:
        lb.insert(tk.END, it)

    def pick():
        sel = lb.curselection()
        if not sel:
            return
        idx = len(scan_history) - 1 - sel[0]
        output = scan_history[idx]["output"]
        if slot == "a":
            cmp_text_a.delete(1.0, tk.END)
            cmp_text_a.insert(1.0, output)
        else:
            cmp_text_b.delete(1.0, tk.END)
            cmp_text_b.insert(1.0, output)
        win.destroy()

    tk.Button(win, text="Select", command=pick, bg=HIGHLIGHT, fg=TEXT_PRIMARY,
              font=FONT_BUTTON, relief="flat", padx=10, pady=5).pack(pady=(0, 10))

# ══════════════════════════════════════════════
#  TAB 5 — TOOLS  (scrollable canvas)
# ══════════════════════════════════════════════

# Scrollable container
tools_canvas = tk.Canvas(tab_tools, bg=DARK_BG, highlightthickness=0)
tools_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
tools_vsb = ttk.Scrollbar(tab_tools, orient="vertical", command=tools_canvas.yview)
tools_vsb.pack(side=tk.RIGHT, fill=tk.Y)
tools_canvas.configure(yscrollcommand=tools_vsb.set)

tools_inner = tk.Frame(tools_canvas, bg=DARK_BG)
tools_inner_id = tools_canvas.create_window((0, 0), window=tools_inner, anchor="nw")

def _tools_resize(event):
    tools_canvas.configure(scrollregion=tools_canvas.bbox("all"))
    tools_canvas.itemconfig(tools_inner_id, width=tools_canvas.winfo_width())

tools_inner.bind("<Configure>", _tools_resize)
tools_canvas.bind("<Configure>", lambda e: tools_canvas.itemconfig(tools_inner_id, width=e.width))

def _mousewheel_tools(event):
    tools_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

def _bind_tools_mousewheel(event):
    # Only capture the mouse wheel while the cursor is actually over this
    # canvas, so scrolling in other tabs/widgets isn't hijacked globally.
    tools_canvas.bind_all("<MouseWheel>", _mousewheel_tools)

def _unbind_tools_mousewheel(event):
    tools_canvas.unbind_all("<MouseWheel>")

tools_canvas.bind("<Enter>", _bind_tools_mousewheel)
tools_canvas.bind("<Leave>", _unbind_tools_mousewheel)

# ── Two-column grid layout ──
tools_left_col  = tk.Frame(tools_inner, bg=DARK_BG)
tools_right_col = tk.Frame(tools_inner, bg=DARK_BG)
tools_left_col.grid(row=0, column=0, sticky="nsew", padx=(8, 4), pady=8)
tools_right_col.grid(row=0, column=1, sticky="nsew", padx=(4, 8), pady=8)
tools_inner.columnconfigure(0, weight=1)
tools_inner.columnconfigure(1, weight=1)

def _tool_card(parent, title):
    """Card with visible border, title label, proper inner padding."""
    outer = tk.Frame(parent, bg=BORDER_COL, padx=1, pady=1)
    outer.pack(fill=tk.X, pady=(0, 12))

    title_bar = tk.Frame(outer, bg=PANEL_BG, pady=5)
    title_bar.pack(fill=tk.X)
    tk.Label(title_bar, text=f"  {title}", bg=PANEL_BG, fg=ACCENT_CYAN,
             font=("Courier New", 9, "bold")).pack(side=tk.LEFT, padx=8)

    inner = tk.Frame(outer, bg=CARD_BG, padx=14, pady=12)
    inner.pack(fill=tk.X)
    return inner

def _tool_btn(parent, text, cmd, style_="normal", pady=4):
    colors = {
        "normal":  (PANEL_BG,   TEXT_PRIMARY, BORDER_COL),
        "accent":  (HIGHLIGHT,  TEXT_PRIMARY, HIGHLIGHT),
        "danger":  ("#4d1919",  ACCENT_RED,   ACCENT_RED),
        "success": ("#0d2b1a",  ACCENT_GREEN, ACCENT_GREEN),
        "warn":    ("#2b2200",  ACCENT_ORANGE,ACCENT_ORANGE),
    }
    bg, fg, border = colors.get(style_, colors["normal"])
    b = tk.Button(parent, text=text, command=cmd,
                  bg=bg, fg=fg, activebackground=HIGHLIGHT, activeforeground=TEXT_PRIMARY,
                  font=FONT_BUTTON, relief="flat", cursor="hand2",
                  padx=10, pady=5, bd=0,
                  highlightthickness=1, highlightbackground=border)
    b.pack(fill=tk.X, pady=(pady, 0))
    return b

# ── LEFT COLUMN ──

# Card 1: Ping Sweep
c_ping = _tool_card(tools_left_col, "PING SWEEP")

tk.Label(c_ping, text="Target Network (CIDR)", bg=CARD_BG, fg=TEXT_MUTED,
         font=FONT_SMALL).pack(anchor="w", pady=(0, 3))
ping_target_entry = tk.Entry(c_ping, bg=PANEL_BG, fg=ACCENT_CYAN, font=FONT_MONO,
                              relief="flat", highlightthickness=1,
                              highlightcolor=ACCENT_CYAN, highlightbackground=BORDER_COL,
                              insertbackground=ACCENT_CYAN)
ping_target_entry.insert(0, "192.168.1.0/24")
ping_target_entry.pack(fill=tk.X, pady=(0, 8))

_tool_btn(c_ping, "▶  Run Ping Sweep", lambda: do_ping_sweep(), style_="accent")

tk.Label(c_ping, text="Results", bg=CARD_BG, fg=TEXT_MUTED,
         font=FONT_SMALL).pack(anchor="w", pady=(10, 3))
ping_out = scrolledtext.ScrolledText(c_ping, bg="#090d12", fg=ACCENT_GREEN,
                                      font=("Courier New", 9), height=8,
                                      relief="flat", highlightthickness=1,
                                      highlightbackground=BORDER_COL,
                                      wrap=tk.WORD)
ping_out.pack(fill=tk.X)

# Card 2: Port Resolver
c_resolver = _tool_card(tools_left_col, "PORT / SERVICE RESOLVER")

tk.Label(c_resolver, text="Enter a port number or service name, then press Enter or Lookup.",
         bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL, wraplength=340, justify="left").pack(anchor="w", pady=(0, 8))

res_row = tk.Frame(c_resolver, bg=CARD_BG)
res_row.pack(fill=tk.X)
tk.Label(res_row, text="Port / Service:", bg=CARD_BG, fg=TEXT_MUTED,
         font=FONT_SMALL).pack(side=tk.LEFT)
res_entry = tk.Entry(res_row, bg=PANEL_BG, fg=TEXT_PRIMARY, font=FONT_MONO,
                      width=14, relief="flat", highlightthickness=1,
                      highlightcolor=BORDER_COL, highlightbackground=BORDER_COL,
                      insertbackground=ACCENT_CYAN)
res_entry.pack(side=tk.LEFT, padx=(6, 0))

def do_resolve(event=None):
    val = res_entry.get().strip()
    if not val:
        return
    if val.isdigit():
        port = int(val)
        try:
            svc = socket.getservbyport(port)
        except Exception:
            svc = PORT_DB.get(port, {}).get("service", "unknown")
        res_result.config(text=f"Port {port}  →  {svc}", fg=ACCENT_GREEN)
    else:
        try:
            port = socket.getservbyname(val)
            res_result.config(text=f"'{val}'  →  port {port}", fg=ACCENT_GREEN)
        except Exception:
            res_result.config(text="Not found", fg=ACCENT_RED)

res_entry.bind("<Return>", do_resolve)

lookup_btn = tk.Button(res_row, text="Lookup", command=do_resolve,
                        bg=PANEL_BG, fg=TEXT_PRIMARY, activebackground=HIGHLIGHT,
                        font=FONT_BUTTON, relief="flat", cursor="hand2",
                        padx=8, pady=3, bd=0,
                        highlightthickness=1, highlightbackground=BORDER_COL)
lookup_btn.pack(side=tk.LEFT, padx=6)

res_result = tk.Label(c_resolver, text="", bg=CARD_BG, fg=ACCENT_CYAN,
                       font=("Courier New", 10, "bold"))
res_result.pack(anchor="w", pady=(8, 0))

# ── RIGHT COLUMN ──

# Card 3: File Encryption
c_enc = _tool_card(tools_right_col, "FILE ENCRYPTION  (Fernet / AES-128)")

tk.Label(c_enc,
         text="Password-protect any file using Fernet symmetric encryption.\n"
              "The encrypted file is saved with a .enc extension.",
         bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL,
         wraplength=340, justify="left").pack(anchor="w", pady=(0, 10))

_tool_btn(c_enc, "🔒  Encrypt File", lambda: encrypt_file(), style_="warn",    pady=0)
_tool_btn(c_enc, "🔓  Decrypt File", lambda: decrypt_file(), style_="success",  pady=6)

# Card 4: External Script Launcher
c_ext = _tool_card(tools_right_col, "EXTERNAL SCRIPT LAUNCHER")

tk.Label(c_ext,
         text="Browse for any Python (.py) script and run it directly.\n"
              "Output will appear in the Scanner log panel.",
         bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL,
         wraplength=340, justify="left").pack(anchor="w", pady=(0, 10))

_tool_btn(c_ext, "📂  Browse & Run Python Script", lambda: launch_external_tool(), style_="accent", pady=0)

# Card 5: Local Network Host List
c_local = _tool_card(tools_right_col, "LOCAL NETWORK HOST LIST")

tk.Label(c_local,
         text="Expand the CIDR range from the Scanner target field\n"
              "and list all usable host addresses.",
         bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL,
         wraplength=340, justify="left").pack(anchor="w", pady=(0, 10))

_tool_btn(c_local, "🌐  List Hosts in Target CIDR", lambda: scan_local_network(), style_="normal", pady=0)

# Card 6: Keyboard Shortcuts Reference
c_keys = _tool_card(tools_right_col, "KEYBOARD SHORTCUTS")

shortcuts_data = [
    ("F5",        "Launch Scan"),
    ("F6",        "Stop Scan"),
    ("Ctrl + S",  "Save Results (.txt)"),
    ("Ctrl + H",  "Export HTML Report"),
]
for key, desc in shortcuts_data:
    row = tk.Frame(c_keys, bg=CARD_BG)
    row.pack(fill=tk.X, pady=2)
    tk.Label(row, text=key, bg=PANEL_BG, fg=ACCENT_CYAN,
             font=("Courier New", 9, "bold"), width=12, anchor="center",
             padx=4, pady=2,
             highlightthickness=1, highlightbackground=BORDER_COL).pack(side=tk.LEFT)
    tk.Label(row, text=f"  {desc}", bg=CARD_BG, fg=TEXT_PRIMARY,
             font=FONT_SMALL).pack(side=tk.LEFT)

def do_ping_sweep():
    target = ping_target_entry.get().strip()
    if not target:
        messagebox.showwarning("Warning", "Enter a target network first.", parent=app)
        return
    ping_out.delete(1.0, tk.END)
    ping_out.insert(tk.END, f"◈ Sweeping {target} ...\n\n")

    def run():
        try:
            net = ipaddress.IPv4Network(target, strict=False)
            hosts = list(net.hosts())[:254]
        except ValueError:
            app.after(0, lambda: ping_out.insert(tk.END, "  ✗  Invalid network address.\n"))
            return
        alive = []
        for host in hosts:
            try:
                proc = subprocess.run(["ping", "-c", "1", "-W", "1", str(host)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if proc.returncode == 0:
                    alive.append(str(host))
                    app.after(0, lambda h=str(host): (
                        ping_out.insert(tk.END, f"  ●  {h}   UP\n"),
                        ping_out.see(tk.END)
                    ))
            except Exception:
                pass
        app.after(0, lambda: (
            ping_out.insert(tk.END, f"\n  ✓  Done — {len(alive)} host(s) alive out of {len(hosts)} scanned.\n"),
            ping_out.see(tk.END)
        ))

    threading.Thread(target=run, daemon=True).start()

# ──────────────────────────────────────────────
#  BOTTOM STATUS BAR
# ──────────────────────────────────────────────
status_bar = tk.Frame(app, bg=PANEL_BG, height=24)
status_bar.pack(fill=tk.X, side=tk.BOTTOM)
status_bar.pack_propagate(False)
status_bar_label = tk.Label(status_bar, text="  MG Network Scanner — Elite Edition  |  Ready",
                              bg=PANEL_BG, fg=TEXT_DIM, font=("Courier New", 8))
status_bar_label.pack(side=tk.LEFT, padx=4)
version_label = tk.Label(status_bar, text="v2.0  |  Kali Linux",
                          bg=PANEL_BG, fg=TEXT_DIM, font=("Courier New", 8))
version_label.pack(side=tk.RIGHT, padx=8)

# ──────────────────────────────────────────────
#  HELPER FUNCTIONS
# ──────────────────────────────────────────────

# ── Validation ──
def validate_ip_or_network(target: str) -> bool:
    target = target.strip()
    if not target:
        return False
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        return True  # allow hostnames

# ── Apply syntax highlighting ──
def highlight_output(text_widget):
    content = text_widget.get(1.0, tk.END)
    for tag in ("open_port","closed","filtered","host_line","banner","error_line","comment"):
        text_widget.tag_remove(tag, "1.0", tk.END)
    for match in re.finditer(r"^.*\bopen\b.*$", content, re.MULTILINE):
        start = f"1.0 + {match.start()} chars"
        end   = f"1.0 + {match.end()} chars"
        text_widget.tag_add("open_port", start, end)
    for match in re.finditer(r"^.*\bclosed\b.*$", content, re.MULTILINE):
        start = f"1.0 + {match.start()} chars"
        end   = f"1.0 + {match.end()} chars"
        text_widget.tag_add("closed", start, end)
    for match in re.finditer(r"^.*\bfiltered\b.*$", content, re.MULTILINE):
        start = f"1.0 + {match.start()} chars"
        end   = f"1.0 + {match.end()} chars"
        text_widget.tag_add("filtered", start, end)
    for match in re.finditer(r"^Nmap scan report.*$", content, re.MULTILINE):
        start = f"1.0 + {match.start()} chars"
        end   = f"1.0 + {match.end()} chars"
        text_widget.tag_add("host_line", start, end)
    for match in re.finditer(r"^\|.*$", content, re.MULTILINE):
        start = f"1.0 + {match.start()} chars"
        end   = f"1.0 + {match.end()} chars"
        text_widget.tag_add("banner", start, end)
    for match in re.finditer(r"^#.*$", content, re.MULTILINE):
        start = f"1.0 + {match.start()} chars"
        end   = f"1.0 + {match.end()} chars"
        text_widget.tag_add("comment", start, end)

# ── Encryption ──
def generate_key(password: str) -> bytes:
    return base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())

def encrypt_file():
    password = simpledialog.askstring("Encrypt", "Password:", show="*", parent=app)
    if not password:
        return
    key = generate_key(password)
    fernet = Fernet(key)
    file_path = filedialog.askopenfilename(title="Select file to encrypt")
    if not file_path:
        return
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        enc_path = file_path + ".enc"
        with open(enc_path, "wb") as f:
            f.write(fernet.encrypt(data))
        messagebox.showinfo("Encrypted", f"File encrypted:\n{enc_path}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def decrypt_file():
    password = simpledialog.askstring("Decrypt", "Password:", show="*", parent=app)
    if not password:
        return
    key = generate_key(password)
    fernet = Fernet(key)
    file_path = filedialog.askopenfilename(title="Select encrypted file")
    if not file_path:
        return
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        dec_data = fernet.decrypt(data)
        dec_path = file_path[:-4] if file_path.endswith(".enc") else file_path + ".dec"
        with open(dec_path, "wb") as f:
            f.write(dec_data)
        messagebox.showinfo("Decrypted", f"File decrypted:\n{dec_path}")
    except Exception as e:
        messagebox.showerror("Error", f"Decryption failed: {e}")

# ── Save Results ──
def save_results(auto_save=False, file_format="txt"):
    results = result_text.get(1.0, tk.END).strip()
    if not results:
        messagebox.showwarning("Warning", "No results to save!")
        return
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        if auto_save:
            fname = f"scan_{timestamp}.{file_format}"
            with open(fname, "w") as f:
                if file_format == "json":
                    json.dump({"results": results, "timestamp": timestamp}, f, indent=2)
                else:
                    f.write(results)
            _log(f"Auto-saved → {fname}")
        else:
            f = filedialog.asksaveasfilename(
                defaultextension=f".{file_format}",
                filetypes=[("Text", "*.txt"), ("JSON", "*.json"), ("All", "*.*")])
            if f:
                with open(f, "w") as fh:
                    if file_format == "json":
                        json.dump({"results": results, "timestamp": timestamp}, fh, indent=2)
                    else:
                        fh.write(results)
                messagebox.showinfo("Saved", f"Results saved:\n{f}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

# ── Export HTML Report ──
def export_html_report():
    results = result_text.get(1.0, tk.END).strip()
    if not results:
        messagebox.showwarning("Warning", "No results to export!")
        return
    f = filedialog.asksaveasfilename(defaultextension=".html",
                                      filetypes=[("HTML", "*.html")])
    if not f:
        return
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target_val = target_entry.get().strip()
    threat_lines = threat_text.get(1.0, tk.END).strip()

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>MG Scan Report — {target_val}</title>
<style>
  body {{ font-family: 'Courier New', monospace; background:#0d1117; color:#e6edf3; margin:0; padding:2rem; }}
  h1 {{ color:#58a6ff; border-bottom:1px solid #30363d; padding-bottom:0.5rem; }}
  h2 {{ color:#3fb950; margin-top:2rem; }}
  pre {{ background:#161b22; border:1px solid #30363d; padding:1rem; border-radius:6px;
         overflow-x:auto; font-size:12px; color:#3fb950; line-height:1.5; }}
  .meta {{ color:#8b949e; font-size:12px; margin-bottom:1rem; }}
  .tag {{ display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:bold; margin:2px; }}
  .CRITICAL {{ background:#4d1919; color:#f85149; }}
  .HIGH {{ background:#2b1800; color:#d29922; }}
  .MEDIUM {{ background:#031d2b; color:#58a6ff; }}
  .LOW {{ background:#0d2b1a; color:#3fb950; }}
  table {{ border-collapse:collapse; width:100%; margin-top:1rem; }}
  th {{ background:#161b22; color:#58a6ff; padding:8px 12px; text-align:left;
        border:1px solid #30363d; font-size:12px; }}
  td {{ padding:6px 12px; border:1px solid #30363d; font-size:11px; }}
</style>
</head>
<body>
<h1>◈ MG Network Scanner — Scan Report</h1>
<div class="meta">
  <strong>Target:</strong> {target_val} &nbsp;|&nbsp;
  <strong>Generated:</strong> {ts}
</div>
<h2>Scan Output</h2>
<pre>{results.replace('<','&lt;').replace('>','&gt;')}</pre>
<h2>Threat Intelligence</h2>
<pre>{threat_lines.replace('<','&lt;').replace('>','&gt;')}</pre>
</body>
</html>"""
    with open(f, "w") as fh:
        fh.write(html)
    messagebox.showinfo("Exported", f"HTML report saved:\n{f}")
    _log(f"HTML report exported → {f}")

# ── Analyze Results (chart) ──
def analyze_results():
    results = result_text.get(1.0, tk.END).strip()
    if not results:
        messagebox.showwarning("Warning", "No results to analyze!")
        return
    text_lower = results.lower()
    open_c    = len(re.findall(r"\bopen\b",     text_lower))
    closed_c  = len(re.findall(r"\bclosed\b",   text_lower))
    filtered_c= len(re.findall(r"\bfiltered\b", text_lower))
    total = open_c + closed_c + filtered_c
    if total == 0:
        messagebox.showinfo("Analysis", "No port state keywords found.")
        return

    win = tk.Toplevel(app)
    win.title("Scan Analytics")
    win.configure(bg=DARK_BG)
    win.geometry("700x520")

    fig, axes = plt.subplots(1, 2, figsize=(9, 4.5))
    fig.patch.set_facecolor(DARK_BG)

    # Pie
    labels = []; sizes = []; colours = []
    for val, lbl, col in [(open_c,"Open",ACCENT_GREEN),(closed_c,"Closed",TEXT_DIM),(filtered_c,"Filtered",ACCENT_ORANGE)]:
        if val > 0:
            labels.append(lbl); sizes.append(val); colours.append(col)
    axes[0].pie(sizes, labels=labels, autopct="%1.0f%%", startangle=90, colors=colours,
                 textprops={"color": TEXT_PRIMARY, "fontsize": 10, "fontfamily": "Courier New"},
                 wedgeprops={"linewidth": 0})
    axes[0].set_facecolor(DARK_BG)
    axes[0].set_title("Port States", color=ACCENT_CYAN, fontfamily="Courier New")

    # Bar — services
    pattern = re.compile(r"(\d+)/\w+\s+open\s+([\w\-\.]+)", re.IGNORECASE)
    services = {}
    for m in pattern.finditer(results):
        svc = m.group(2)
        services[svc] = services.get(svc, 0) + 1
    if services:
        top = sorted(services.items(), key=lambda x: x[1], reverse=True)[:10]
        svcs, cnts = zip(*top)
        bar_colors = [ACCENT_GREEN if c > 1 else ACCENT_CYAN for c in cnts]
        axes[1].barh(list(svcs), list(cnts), color=bar_colors)
        axes[1].set_facecolor(DARK_BG)
        axes[1].tick_params(colors=TEXT_PRIMARY, labelsize=8)
        axes[1].spines[:].set_color(BORDER_COL)
        axes[1].set_title("Top Services", color=ACCENT_CYAN, fontfamily="Courier New")
        for spine in axes[1].spines.values():
            spine.set_edgecolor(BORDER_COL)

    fig.tight_layout(pad=2)
    canvas = FigureCanvasTkAgg(fig, master=win)
    canvas.draw()
    canvas.get_tk_widget().configure(bg=DARK_BG)
    canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    # Summary stats
    stats_frame = tk.Frame(win, bg=PANEL_BG)
    stats_frame.pack(fill=tk.X, padx=10, pady=(0, 10))
    for lbl, val, col in [("Open", open_c, ACCENT_GREEN), ("Closed", closed_c, TEXT_DIM),
                            ("Filtered", filtered_c, ACCENT_ORANGE), ("Total", total, ACCENT_CYAN)]:
        card = tk.Frame(stats_frame, bg=CARD_BG, padx=12, pady=6)
        card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4, pady=4)
        tk.Label(card, text=lbl, bg=CARD_BG, fg=TEXT_MUTED, font=FONT_SMALL).pack()
        tk.Label(card, text=str(val), bg=CARD_BG, fg=col, font=FONT_BIG).pack()

# ── Launch External Tool ──
def launch_external_tool():
    tool_path = filedialog.askopenfilename(title="Select Python script",
                                            filetypes=[("Python", "*.py"), ("All", "*.*")])
    if not tool_path:
        return

    def run():
        try:
            st = time.time()
            proc = subprocess.run(["python3", tool_path],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            output  = proc.stdout if proc.returncode == 0 else proc.stderr
            duration = time.time() - st
            app.after(0, lambda: (_log(f"External: {os.path.basename(tool_path)} — {duration:.1f}s"),
                                   log_text.insert(tk.END, output + "\n"),
                                   log_text.see(tk.END)))
        except Exception as e:
            app.after(0, lambda err=e: messagebox.showerror("Error", str(err)))

    threading.Thread(target=run, daemon=True).start()

# ── Scan Local Network ──
def scan_local_network():
    target_ip = target_entry.get().strip()
    if not target_ip:
        messagebox.showwarning("Warning", "Set a target first.")
        return
    try:
        network = ipaddress.IPv4Network(target_ip, strict=False)
        hosts = [str(h) for h in network.hosts()]
        result_text.delete(1.0, tk.END)
        result_text.insert(tk.END, f"# Hosts in {target_ip} ({len(hosts)} usable addresses)\n")
        for h in hosts:
            result_text.insert(tk.END, h + "\n")
    except ValueError as e:
        messagebox.showerror("Error", str(e))

# ── Presets ──
def _apply_preset(scan_t, intensity, port_r, svc, os_, skip, verbose, trace, scr_default, scr_safe, scr_vuln, label):
    scan_type_var.set(scan_t)
    intensity_var.set(intensity)
    port_range_entry.delete(0, tk.END)
    port_range_entry.insert(0, port_r)
    service_detect_var.set(svc)
    os_detect_var.set(os_)
    skip_discovery_var.set(skip)
    verbose_var.set(verbose)
    traceroute_var.set(trace)
    script_default_var.set(scr_default)
    script_safe_var.set(scr_safe)
    script_vuln_var.set(scr_vuln)
    _log(f"[Preset] {label} applied.")

def quick_scan_preset():
    _apply_preset("-sS (Stealth SYN)", "-T4 (Aggressive)", "1-1000",
                   True, False, False, True, False, True, False, False, "Quick Scan")

def full_scan_preset():
    _apply_preset("-sS (Stealth SYN)", "-T3 (Normal)", "1-65535",
                   True, True, False, True, True, True, True, False, "Full Scan")

def stealth_preset():
    _apply_preset("-sS (Stealth SYN)", "-T1 (Sneaky)", "1-1000",
                   False, False, True, False, False, False, False, False, "Stealth Scan")

def ping_preset():
    _apply_preset("-sT (TCP Connect)", "-T4 (Aggressive)", "22,80,443",
                   False, False, False, True, False, False, False, False, "Ping/Check Preset")

# ── Active scan process reference ──
_current_proc = [None]

def stop_scan():
    proc = _current_proc[0]
    if proc and proc.poll() is None:
        proc.terminate()
        _log("Scan terminated by user.")
        progress_bar.stop()
        run_button.config(state=tk.NORMAL)
        status_label.config(text="STOPPED")
        status_dot.config(fg=ACCENT_RED)
        status_bar_label.config(text="  Scan stopped by user.")
    else:
        _log("No active scan to stop.")

# ── Main Nmap Runner ──
def run_nmap():
    target = target_entry.get().strip()
    if not target or not validate_ip_or_network(target):
        messagebox.showwarning("Invalid Target", "Please enter a valid IP / hostname / CIDR range!")
        return

    scan_type_flag = scan_type_var.get().split()[0]
    intensity_flag = intensity_var.get().split()[0]
    custom_args    = custom_args_entry.get().strip()
    port_range     = port_range_entry.get().strip()
    nse_custom     = nse_custom_entry.get().strip()
    if nse_custom in ("", "e.g. vuln,exploit"):
        nse_custom = ""

    command = ["nmap", scan_type_flag, intensity_flag]

    if port_range:
        command.extend(["-p", port_range])
    elif top_ports_var.get():
        command.extend(["--top-ports", "100"])

    if service_detect_var.get():   command.append("-sV")
    if os_detect_var.get():        command.append("-O")
    if skip_discovery_var.get():   command.append("-Pn")
    if verbose_var.get():          command.append("-v")
    if dns_disable_var.get():      command.append("-n")
    if ipv6_var.get():             command.append("-6")
    if traceroute_var.get():       command.append("--traceroute")
    if aggressive_var.get():       command.append("-A")

    scripts = []
    if script_default_var.get():   scripts.append("default")
    if script_safe_var.get():      scripts.append("safe")
    if script_vuln_var.get():      scripts.append("vuln")
    if nse_custom:                 scripts.extend(nse_custom.split(","))
    if scripts:
        command.extend(["--script", ",".join(scripts)])

    if custom_args:
        command.extend(custom_args.split())

    command.append(target)

    _log(f"CMD: {' '.join(command)}")
    progress_bar.start(12)
    run_button.config(state=tk.DISABLED)
    status_label.config(text="SCANNING...")
    status_dot.config(fg=ACCENT_ORANGE)
    status_bar_label.config(text=f"  Scanning: {target}")
    result_text.delete(1.0, tk.END)
    result_text.insert(tk.END, f"# MG Scanner  —  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    result_text.insert(tk.END, f"# Target: {target}\n# CMD: {' '.join(command)}\n\n")

    start_time = time.time()
    elapsed_label.config(text="")

    def tick():
        elapsed = time.time() - start_time
        elapsed_label.config(text=f"{elapsed:.1f}s")
        if run_button["state"] == tk.DISABLED:
            app.after(500, tick)

    app.after(500, tick)

    def execute():
        try:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            _current_proc[0] = proc
            # Stream output line by line
            lines = []
            for line in proc.stdout:
                lines.append(line)
                app.after(0, lambda l=line: (
                    result_text.insert(tk.END, l),
                    result_text.see(tk.END)
                ))
            proc.wait()
            output = "".join(lines)
            if proc.returncode != 0:
                err = proc.stderr.read()
                output += err
                app.after(0, lambda e=err: result_text.insert(tk.END, e))
            rc = proc.returncode
        except Exception as e:
            output = f"Error: {e}"
            rc = -1

        duration = time.time() - start_time
        open_count = len(re.findall(r"\bopen\b", output, re.IGNORECASE))

        def finish():
            progress_bar.stop()
            run_button.config(state=tk.NORMAL)
            elapsed_label.config(text=f"{duration:.1f}s")
            highlight_output(result_text)
            run_threat_analysis(output)

            if rc == 0:
                status_label.config(text="DONE")
                status_dot.config(fg=ACCENT_GREEN)
                status_bar_label.config(text=f"  Scan completed in {duration:.1f}s  —  {open_count} open port(s)")
                _log(f"Scan completed in {duration:.1f}s  —  {open_count} open port(s)  —  {target}")
                if auto_save_var.get():
                    save_results(auto_save=True)
                if sound_alert_var.get():
                    app.bell()
                notebook.select(2)  # switch to Vulnerabilities tab
            else:
                status_label.config(text="FAILED")
                status_dot.config(fg=ACCENT_RED)
                status_bar_label.config(text="  Scan failed!")
                _log(f"Scan FAILED (code {rc}).")
                messagebox.showerror("Scan Failed", f"nmap returned code {rc}.\n\nCheck the output panel.")

            # Save to history
            scan_history.append({
                "timestamp":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "target":     target,
                "command":    " ".join(command),
                "output":     output,
                "duration":   duration,
                "open_count": open_count,
                "rc":         rc,
            })
            refresh_history_tree()

        app.after(0, finish)

    threading.Thread(target=execute, daemon=True).start()

# ── Periodic Scan ──
periodic_scan_started = False

def start_periodic_scan():
    global periodic_scan_started
    if period_var.get() == "Disabled":
        messagebox.showinfo("Periodic Scan", "Select a schedule other than 'Disabled'.")
        return
    if periodic_scan_started:
        messagebox.showinfo("Periodic Scan", "Already running.")
        return
    target = target_entry.get().strip()
    if not target:
        messagebox.showwarning("Warning", "Set a target first.")
        return

    delay_map = {
        "Every 5 min (debug)": 5 * 60 * 1000,
        "Hourly": 60 * 60 * 1000,
        "Daily":  24 * 60 * 60 * 1000,
        "Weekly": 7 * 24 * 60 * 60 * 1000,
    }
    delay_ms = delay_map.get(period_var.get(), 24 * 60 * 60 * 1000)
    periodic_scan_started = True

    def schedule():
        run_nmap()
        app.after(delay_ms, schedule)

    _log(f"[Periodic] Started — interval: {period_var.get()}")
    schedule()

# ── Exit ──
def on_exit():
    if messagebox.askyesno("Exit", "Quit MG Network Scanner?"):
        proc = _current_proc[0]
        if proc and proc.poll() is None:
            proc.terminate()
        app.destroy()

app.protocol("WM_DELETE_WINDOW", on_exit)

# ── Keyboard Shortcuts ──
app.bind("<F5>",        lambda e: run_nmap())
app.bind("<F6>",        lambda e: stop_scan())
app.bind("<Control-s>", lambda e: save_results())
app.bind("<Control-h>", lambda e: export_html_report())

# ══════════════════════════════════════════════
#  TAB 6 — AI AGENT  (multi-provider)
# ══════════════════════════════════════════════

ai_conversation = []
ai_api_key      = {"key": ""}

# Provider configs
AI_PROVIDERS = {
    "Anthropic (Paid)": {
        "base_url": "https://api.anthropic.com",
        "models":   ["claude-sonnet-4-20250514", "claude-haiku-4-5-20251001"],
        "hint":     "console.anthropic.com  →  API Keys  →  Create Key",
        "color":    ACCENT_PURPLE,
        "free":     False,
    },
    "OpenRouter — FREE": {
        "base_url": "https://openrouter.ai/api/v1",
        "models":   [
            "meta-llama/llama-3.3-70b-instruct:free",
            "deepseek/deepseek-r1:free",
            "deepseek/deepseek-chat-v3-0324:free",
            "google/gemma-3-27b-it:free",
            "mistralai/mistral-7b-instruct:free",
        ],
        "hint":     "openrouter.ai  →  Sign Up Free  →  API Keys  →  Create Key",
        "color":    ACCENT_GREEN,
        "free":     True,
    },
    "Google Gemini — FREE": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "models":   ["gemini-2.0-flash", "gemini-1.5-flash", "gemini-1.5-pro"],
        "hint":     "aistudio.google.com  →  Sign in  →  Get API Key  (1500 req/day free)",
        "color":    ACCENT_CYAN,
        "free":     True,
    },
    "Ollama — LOCAL FREE": {
        "base_url": "http://localhost:11434/v1",
        "models":   ["llama3.2", "llama3.1", "deepseek-r1", "mistral", "qwen2.5"],
        "hint":     "No key needed! Run: ollama serve  then: ollama pull llama3.2",
        "color":    ACCENT_ORANGE,
        "free":     True,
    },
}

AI_SYSTEM_PROMPT = """You are CyberGuard AI, an elite network security analyst assistant embedded inside the MG Network Scanner tool running on Kali Linux.

Your capabilities:
- Analyze raw Nmap scan output and extract actionable intelligence
- Explain open ports, services, and their security implications
- Suggest specific nmap commands for deeper investigation
- Identify vulnerabilities based on open ports/services (CVE awareness)
- Recommend remediation steps in priority order
- Explain attack vectors for discovered services
- Generate professional security report summaries
- Answer any cybersecurity, networking, or penetration testing question

Tone: Expert, concise, direct. Use markdown-style formatting with headers and bullet points.
When analyzing scan results, always structure your response as:
1. SUMMARY — host count, open port count, risk level
2. FINDINGS — per-port risk analysis
3. CRITICAL ACTIONS — immediate remediation steps
4. NEXT STEPS — suggested follow-up nmap commands

You have full context of the scan results shared with you."""

# ── Layout ──
ai_main = tk.Frame(tab_ai, bg=DARK_BG)
ai_main.pack(fill=tk.BOTH, expand=True)

# ── Top bar ──
ai_topbar = tk.Frame(ai_main, bg=PANEL_BG, pady=8)
ai_topbar.pack(fill=tk.X)
tk.Label(ai_topbar, text="  ✦  CYBERGUARD AI  —  Security Analysis Agent",
         bg=PANEL_BG, fg=ACCENT_CYAN, font=("Courier New", 12, "bold")).pack(side=tk.LEFT, padx=8)
ai_status_lbl = tk.Label(ai_topbar, text="●  READY", bg=PANEL_BG,
                          fg=ACCENT_GREEN, font=("Courier New", 9, "bold"))
ai_status_lbl.pack(side=tk.RIGHT, padx=16)
tk.Frame(ai_main, bg=BORDER_COL, height=1).pack(fill=tk.X)

# ── Provider selector bar ──
ai_provider_bar = tk.Frame(ai_main, bg=CARD_BG, pady=8, padx=10)
ai_provider_bar.pack(fill=tk.X)

tk.Label(ai_provider_bar, text="Provider:", bg=CARD_BG, fg=TEXT_MUTED,
         font=("Courier New", 9, "bold")).grid(row=0, column=0, sticky="w", padx=(0,8))

ai_provider_var = tk.StringVar(value="OpenRouter — FREE")
ai_provider_combo = ttk.Combobox(ai_provider_bar, textvariable=ai_provider_var,
                                  values=list(AI_PROVIDERS.keys()),
                                  state="readonly", width=24, font=FONT_SMALL)
ai_provider_combo.grid(row=0, column=1, sticky="w", padx=(0,10))

tk.Label(ai_provider_bar, text="Model:", bg=CARD_BG, fg=TEXT_MUTED,
         font=("Courier New", 9, "bold")).grid(row=0, column=2, sticky="w", padx=(0,8))

ai_model_var = tk.StringVar(value="meta-llama/llama-3.3-70b-instruct:free")
ai_model_combo = ttk.Combobox(ai_provider_bar, textvariable=ai_model_var,
                               values=AI_PROVIDERS["OpenRouter — FREE"]["models"],
                               state="readonly", width=38, font=FONT_SMALL)
ai_model_combo.grid(row=0, column=3, sticky="w", padx=(0,10))

# Free badge
ai_free_badge = tk.Label(ai_provider_bar, text=" ✓ FREE ", bg="#0d2b1a", fg=ACCENT_GREEN,
                          font=("Courier New", 8, "bold"),
                          highlightthickness=1, highlightbackground=ACCENT_GREEN, padx=4)
ai_free_badge.grid(row=0, column=4, padx=6)

def _on_provider_change(*_):
    prov = ai_provider_var.get()
    cfg  = AI_PROVIDERS[prov]
    ai_model_combo.config(values=cfg["models"])
    ai_model_var.set(cfg["models"][0])
    ai_hint_lbl.config(text=f"  ℹ  {cfg['hint']}", fg=cfg["color"])
    if cfg["free"]:
        ai_free_badge.config(text=" ✓ FREE ", bg="#0d2b1a", fg=ACCENT_GREEN,
                              highlightbackground=ACCENT_GREEN)
    else:
        ai_free_badge.config(text=" $ PAID ", bg="#2b1800", fg=ACCENT_ORANGE,
                              highlightbackground=ACCENT_ORANGE)
    if prov == "Ollama — LOCAL FREE":
        ai_key_entry.config(state=tk.DISABLED, fg=TEXT_DIM)
        ai_key_hint.config(text="No API key needed for Ollama")
    else:
        ai_key_entry.config(state=tk.NORMAL, fg=ACCENT_CYAN)
        ai_key_hint.config(text="Paste your API key here")

ai_provider_combo.bind("<<ComboboxSelected>>", _on_provider_change)

# ── API Key row ──
ai_key_bar = tk.Frame(ai_main, bg=PANEL_BG, pady=6, padx=10)
ai_key_bar.pack(fill=tk.X)

tk.Label(ai_key_bar, text="API Key:", bg=PANEL_BG, fg=TEXT_MUTED,
         font=("Courier New", 9, "bold")).pack(side=tk.LEFT, padx=(0,6))

ai_key_entry = tk.Entry(ai_key_bar, bg=CARD_BG, fg=ACCENT_CYAN, font=FONT_MONO,
                         show="●", relief="flat", width=48,
                         highlightthickness=1, highlightcolor=ACCENT_CYAN,
                         highlightbackground=BORDER_COL, insertbackground=ACCENT_CYAN)
ai_key_entry.pack(side=tk.LEFT, padx=(0,6))

def ai_save_key():
    prov = ai_provider_var.get()
    if prov == "Ollama — LOCAL FREE":
        ai_api_key["key"] = "ollama"
        ai_status_lbl.config(text="●  OLLAMA SET", fg=ACCENT_ORANGE)
        _log("[AI] Ollama (local) selected — no key needed.")
        return
    key = ai_key_entry.get().strip()
    if not key:
        messagebox.showwarning("API Key", "Please paste your API key first.")
        return
    ai_api_key["key"] = key
    ai_status_lbl.config(text="●  KEY SET", fg=ACCENT_GREEN)
    _log(f"[AI] Key saved for provider: {prov}")

ai_key_btn = tk.Button(ai_key_bar, text="✔ Save & Connect",
                        command=ai_save_key,
                        bg=HIGHLIGHT, fg=TEXT_PRIMARY,
                        activebackground=ACCENT_CYAN, activeforeground=DARK_BG,
                        font=FONT_BUTTON, relief="flat", cursor="hand2",
                        padx=10, pady=3, bd=0,
                        highlightthickness=1, highlightbackground=HIGHLIGHT)
ai_key_btn.pack(side=tk.LEFT, padx=(0,10))

ai_key_hint = tk.Label(ai_key_bar, text="Paste your API key here",
                        bg=PANEL_BG, fg=TEXT_DIM, font=("Courier New", 8, "italic"))
ai_key_hint.pack(side=tk.LEFT)

# ── Hint bar (shows where to get the key) ──
ai_hint_lbl = tk.Label(ai_main,
    text=f"  ℹ  {AI_PROVIDERS['OpenRouter — FREE']['hint']}",
    bg=DARK_BG, fg=ACCENT_GREEN, font=("Courier New", 8, "italic"), anchor="w")
ai_hint_lbl.pack(fill=tk.X, padx=10, pady=(2, 0))

tk.Frame(ai_main, bg=BORDER_COL, height=1).pack(fill=tk.X, pady=(4,0))

# ── Quick-action buttons ──
ai_actions_bar = tk.Frame(ai_main, bg=DARK_BG, pady=5)
ai_actions_bar.pack(fill=tk.X, padx=8)
tk.Label(ai_actions_bar, text="Quick Actions:", bg=DARK_BG,
         fg=TEXT_MUTED, font=FONT_SMALL).pack(side=tk.LEFT, padx=(0,6))

def _ai_quick_btn(text, prompt_fn):
    b = tk.Button(ai_actions_bar, text=text,
                  bg=PANEL_BG, fg=ACCENT_CYAN, activebackground=HIGHLIGHT,
                  activeforeground=TEXT_PRIMARY, font=FONT_SMALL,
                  relief="flat", cursor="hand2", padx=8, pady=3, bd=0,
                  highlightthickness=1, highlightbackground=BORDER_COL,
                  command=prompt_fn)
    b.pack(side=tk.LEFT, padx=3)
    return b

def _ai_inject(text):
    ai_input.delete("1.0", tk.END)
    ai_input.insert("1.0", text)
    ai_send()

def _get_last_scan():
    results = result_text.get("1.0", tk.END).strip()
    if results and len(results) > 50:
        return results
    return "[No scan results yet — run a scan first in the SCANNER tab]"

_ai_quick_btn("🔍 Analyze Last Scan",
    lambda: _ai_inject(f"Analyze this Nmap scan output and give me a full security assessment:\n\n{_get_last_scan()}"))
_ai_quick_btn("⚠ Critical Ports?",
    lambda: _ai_inject(f"Which ports in this scan are most dangerous and why?\n\n{_get_last_scan()}"))
_ai_quick_btn("🛡 Fix Steps",
    lambda: _ai_inject(f"Give me step-by-step remediation commands for every vulnerability:\n\n{_get_last_scan()}"))
_ai_quick_btn("📋 Write Report",
    lambda: _ai_inject(f"Write a professional penetration testing report section based on:\n\n{_get_last_scan()}"))
_ai_quick_btn("🔧 Next Nmap Cmd",
    lambda: _ai_inject(f"Suggest the best follow-up nmap command with explanation:\n\n{_get_last_scan()}"))
_ai_quick_btn("🗑 Clear Chat",
    lambda: (ai_conversation.clear(),
             ai_chat_text.config(state=tk.NORMAL),
             ai_chat_text.delete("1.0", tk.END),
             ai_chat_text.config(state=tk.DISABLED),
             _ai_insert_banner()))

tk.Frame(ai_main, bg=BORDER_COL, height=1).pack(fill=tk.X)

# ── Chat display ──
ai_chat_frame = tk.Frame(ai_main, bg=DARK_BG)
ai_chat_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=(6,4))

ai_chat_text = tk.Text(ai_chat_frame, bg="#090d12", fg=TEXT_PRIMARY,
                        font=("Courier New", 10), relief="flat", wrap=tk.WORD,
                        state=tk.DISABLED, spacing3=4,
                        highlightthickness=1, highlightbackground=BORDER_COL,
                        selectbackground=HIGHLIGHT)
ai_chat_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
ai_chat_vsb = ttk.Scrollbar(ai_chat_frame, orient="vertical", command=ai_chat_text.yview)
ai_chat_vsb.pack(side=tk.RIGHT, fill=tk.Y)
ai_chat_text.configure(yscrollcommand=ai_chat_vsb.set)

ai_chat_text.tag_configure("user_label",  foreground=ACCENT_CYAN,   font=("Courier New", 9, "bold"))
ai_chat_text.tag_configure("user_msg",    foreground=TEXT_PRIMARY,  font=("Courier New", 10))
ai_chat_text.tag_configure("ai_label",    foreground=ACCENT_GREEN,  font=("Courier New", 9, "bold"))
ai_chat_text.tag_configure("ai_msg",      foreground="#c9d1d9",     font=("Courier New", 10))
ai_chat_text.tag_configure("ai_header",   foreground=ACCENT_CYAN,   font=("Courier New", 10, "bold"))
ai_chat_text.tag_configure("ai_bullet",   foreground=ACCENT_GREEN,  font=("Courier New", 10))
ai_chat_text.tag_configure("ai_critical", foreground=ACCENT_RED,    font=("Courier New", 10, "bold"))
ai_chat_text.tag_configure("ai_warning",  foreground=ACCENT_ORANGE, font=("Courier New", 10))
ai_chat_text.tag_configure("ai_code",     foreground=ACCENT_PURPLE, font=("Courier New", 9),
                             background=PANEL_BG)
ai_chat_text.tag_configure("separator",   foreground=TEXT_DIM)
ai_chat_text.tag_configure("thinking",    foreground=TEXT_DIM,      font=("Courier New", 9, "italic"))
ai_chat_text.tag_configure("banner",      foreground=ACCENT_CYAN,   font=("Courier New", 10))

# ── Input area ──
ai_input_frame = tk.Frame(ai_main, bg=PANEL_BG, pady=6)
ai_input_frame.pack(fill=tk.X, padx=8, pady=(0,6))

ai_input = tk.Text(ai_input_frame, bg=CARD_BG, fg=TEXT_PRIMARY, font=FONT_MONO,
                    height=3, relief="flat", wrap=tk.WORD,
                    highlightthickness=1, highlightcolor=ACCENT_CYAN,
                    highlightbackground=BORDER_COL, insertbackground=ACCENT_CYAN)
ai_input.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0,6))

ai_btn_col = tk.Frame(ai_input_frame, bg=PANEL_BG)
ai_btn_col.pack(side=tk.RIGHT)

ai_send_btn = tk.Button(ai_btn_col, text="▶ SEND\n(Ctrl+↵)",
                         bg=HIGHLIGHT, fg=TEXT_PRIMARY,
                         activebackground=ACCENT_CYAN, activeforeground=DARK_BG,
                         font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
                         padx=10, pady=6, bd=0,
                         highlightthickness=1, highlightbackground=ACCENT_CYAN,
                         command=lambda: ai_send())
ai_send_btn.pack(fill=tk.X, pady=(0,4))

ai_stop_btn = tk.Button(ai_btn_col, text="■ STOP",
                         bg="#4d1919", fg=ACCENT_RED,
                         activebackground=ACCENT_RED, activeforeground=DARK_BG,
                         font=("Courier New", 9, "bold"), relief="flat", cursor="hand2",
                         padx=10, pady=4, bd=0,
                         highlightthickness=1, highlightbackground=ACCENT_RED,
                         command=lambda: ai_stop())
ai_stop_btn.pack(fill=tk.X)

ai_input.bind("<Control-Return>", lambda e: ai_send())

ai_token_lbl = tk.Label(ai_main, text="Tokens used this session: 0",
                          bg=DARK_BG, fg=TEXT_DIM, font=("Courier New", 8), anchor="e")
ai_token_lbl.pack(fill=tk.X, padx=12, pady=(0,2))

# ── State ──
ai_total_tokens = [0]
ai_running      = [False]
ai_stop_flag    = [False]

# ── Helpers ──
def _ai_write(text, tag="ai_msg", newline=True):
    ai_chat_text.config(state=tk.NORMAL)
    ai_chat_text.insert(tk.END, text + ("\n" if newline else ""), tag)
    ai_chat_text.see(tk.END)
    ai_chat_text.config(state=tk.DISABLED)

def _ai_insert_banner():
    prov = ai_provider_var.get()
    cfg  = AI_PROVIDERS[prov]
    _ai_write("┌──────────────────────────────────────────────────────────┐", "banner")
    _ai_write("│   ✦  CYBERGUARD AI  —  MG Network Scanner Elite Edition  │", "banner")
    _ai_write("└──────────────────────────────────────────────────────────┘", "banner")
    if cfg["free"]:
        _ai_write(f"  Provider : {prov}", "ai_bullet")
        _ai_write(f"  Model    : {ai_model_var.get()}", "ai_bullet")
        _ai_write("  Cost     : FREE ✓\n", "ai_bullet")
    else:
        _ai_write(f"  Provider : {prov}", "ai_warning")
        _ai_write(f"  Model    : {ai_model_var.get()}", "ai_warning")
        _ai_write("  Cost     : Pay-per-token\n", "ai_warning")
    _ai_write("  → Paste your API key above and click  ✔ Save & Connect", "thinking")
    _ai_write("  → Then use Quick Actions or type your question below.\n", "thinking")

def _ai_format_and_write(text: str):
    for line in text.split("\n"):
        s = line.strip()
        if s.startswith("# ") or s.startswith("## ") or s.startswith("### "):
            _ai_write(line, "ai_header")
        elif s.startswith("- ") or s.startswith("* ") or s.startswith("• "):
            _ai_write(line, "ai_bullet")
        elif s.startswith("```") or s.startswith("`nmap") or s.startswith("`sudo"):
            _ai_write(line, "ai_code")
        elif any(w in s.upper() for w in ["CRITICAL","SEVERE","EXPLOIT","ATTACK","BREACH","CVE-"]):
            _ai_write(line, "ai_critical")
        elif any(w in s.upper() for w in ["WARNING","CAUTION","HIGH RISK","VULNERABLE","EXPOSED"]):
            _ai_write(line, "ai_warning")
        else:
            _ai_write(line, "ai_msg")

def ai_stop():
    ai_stop_flag[0] = True
    ai_status_lbl.config(text="●  STOPPED", fg=ACCENT_ORANGE)
    _ai_write("\n[Stopped by user]\n", "thinking")

def ai_send(event=None):
    if ai_running[0]:
        return
    user_text = ai_input.get("1.0", tk.END).strip()
    if not user_text:
        return

    api_key  = ai_api_key["key"].strip()
    prov     = ai_provider_var.get()
    cfg      = AI_PROVIDERS[prov]

    # Ollama needs no key
    if prov != "Ollama — LOCAL FREE" and not api_key:
        messagebox.showwarning("API Key Required",
            f"Please paste your API key and click  ✔ Save & Connect\n\n"
            f"Where to get it:\n{cfg['hint']}")
        return

    _ai_write(f"\n┌─ YOU  [{datetime.now().strftime('%H:%M:%S')}]", "user_label")
    _ai_write(f"{user_text}\n", "user_msg")

    ai_conversation.append({"role": "user", "content": user_text})
    ai_input.delete("1.0", tk.END)

    ai_running[0]   = True
    ai_stop_flag[0] = False
    ai_send_btn.config(state=tk.DISABLED)
    ai_status_lbl.config(text="●  THINKING...", fg=ACCENT_ORANGE)
    _ai_write(f"┌─ CYBERGUARD AI  [{prov}]", "ai_label")

    def call_api():
        try:
            from openai import OpenAI

            # Build client — Ollama needs no auth header
            if prov == "Ollama — LOCAL FREE":
                client = OpenAI(base_url=cfg["base_url"], api_key="ollama")
            elif prov == "Google Gemini — FREE":
                client = OpenAI(base_url=cfg["base_url"], api_key=api_key)
            else:
                # Anthropic direct or OpenRouter
                client = OpenAI(base_url=cfg["base_url"], api_key=api_key)

            messages_to_send = [{"role": "system", "content": AI_SYSTEM_PROMPT}] + ai_conversation[-20:]

            model = ai_model_var.get()
            full_response = ""
            input_tokens  = 0
            output_tokens = 0

            # Streaming via OpenAI-compatible API
            stream = client.chat.completions.create(
                model=model,
                messages=messages_to_send,
                max_tokens=2048,
                stream=True,
            )

            for chunk in stream:
                if ai_stop_flag[0]:
                    break
                delta = chunk.choices[0].delta.content or ""
                if delta:
                    full_response += delta
                    app.after(0, lambda t=delta: (
                        ai_chat_text.config(state=tk.NORMAL),
                        ai_chat_text.insert(tk.END, t, "ai_msg"),
                        ai_chat_text.see(tk.END),
                        ai_chat_text.config(state=tk.DISABLED)
                    ))
                # Try to read usage from last chunk
                if hasattr(chunk, "usage") and chunk.usage:
                    try:
                        input_tokens  = chunk.usage.prompt_tokens
                        output_tokens = chunk.usage.completion_tokens
                    except Exception:
                        pass

            if not ai_stop_flag[0]:
                ai_conversation.append({"role": "assistant", "content": full_response})

            ai_total_tokens[0] += input_tokens + output_tokens

            def finish(inp=input_tokens, out=output_tokens):
                token_info = f"{inp} in / {out} out" if inp or out else "tokens not reported"
                _ai_write(f"\n└─ [{token_info}]  Session total: {ai_total_tokens[0]}\n", "separator")
                ai_running[0] = False
                ai_send_btn.config(state=tk.NORMAL)
                ai_status_lbl.config(text="●  READY", fg=ACCENT_GREEN)
                ai_token_lbl.config(text=f"Tokens this session: {ai_total_tokens[0]:,}")
                _log(f"[AI] Done — {prov} — {inp+out} tokens")

            app.after(0, finish)

        except Exception as e:
            err = str(e)
            if "401" in err or "auth" in err.lower():
                err = f"Invalid API key for {prov}. Double-check and re-save."
            elif "429" in err:
                err = "Rate limit hit — wait a moment and try again."
            elif "connect" in err.lower() or "connection" in err.lower():
                if prov == "Ollama — LOCAL FREE":
                    err = "Ollama not running!  Open a terminal and run:  ollama serve"
                else:
                    err = "Network error — check your internet connection."
            elif "model" in err.lower():
                err = f"Model '{ai_model_var.get()}' not found. Try a different model."

            def show_err(msg=err):
                _ai_write(f"\n⚠  {msg}\n", "ai_critical")
                ai_running[0] = False
                ai_send_btn.config(state=tk.NORMAL)
                ai_status_lbl.config(text="●  ERROR", fg=ACCENT_RED)
                _log(f"[AI] Error: {msg}")
            app.after(0, show_err)

    threading.Thread(target=call_api, daemon=True).start()

_ai_insert_banner()




# ── Tooltip helper ──
class Tooltip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text   = text
        widget.bind("<Enter>", self.show)
        widget.bind("<Leave>", self.hide)
        self.tw = None

    def show(self, event=None):
        x = self.widget.winfo_rootx() + 20
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        self.tw = tk.Toplevel(self.widget)
        self.tw.wm_overrideredirect(True)
        self.tw.wm_geometry(f"+{x}+{y}")
        lbl = tk.Label(self.tw, text=self.text, bg=CARD_BG, fg=TEXT_PRIMARY,
                       font=("Courier New", 8), relief="flat", padx=6, pady=4,
                       highlightthickness=1, highlightbackground=BORDER_COL)
        lbl.pack()

    def hide(self, event=None):
        if self.tw:
            self.tw.destroy()
            self.tw = None

# Attach tooltips to key buttons
Tooltip(run_button,  "F5 — Launch Nmap scan with current settings")
Tooltip(stop_button, "F6 — Terminate running scan")

# ──────────────────────────────────────────────
#  STARTUP
# ──────────────────────────────────────────────
_log("MG Network Scanner Elite Edition initialised.")
_log("Press F5 to start a scan, F6 to stop.")
_log("Ensure nmap is installed: sudo apt install nmap")

if __name__ == "__main__":
    app.mainloop()
