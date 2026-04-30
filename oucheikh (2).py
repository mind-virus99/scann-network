#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════╗
║              oucheikh — Network Scanner               ║
║         ARP + Ping + Hostname  |  Terminal + GUI      ║
╚═══════════════════════════════════════════════════════╝
"""

import subprocess, ipaddress, threading, socket, time, sys, os
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime
import concurrent.futures

# ══════════════════════════════════════════════
#  COULEURS TERMINAL  (style Kali)
# ══════════════════════════════════════════════
R  = "\033[0m"
B  = "\033[1m"
CY = "\033[96m"
GR = "\033[92m"
RD = "\033[91m"
YL = "\033[93m"
MG = "\033[95m"
DM = "\033[2m"

def cls():
    os.system("cls" if os.name == "nt" else "clear")

def banner():
    cls()
    print(f"""
{CY}{B}
 ██████╗ ██╗   ██╗ ██████╗██╗  ██╗███████╗██╗██╗  ██╗██╗  ██╗
██╔═══██╗██║   ██║██╔════╝██║  ██║██╔════╝██║██║ ██╔╝██║  ██║
██║   ██║██║   ██║██║     ███████║█████╗  ██║█████╔╝ ███████║
██║   ██║██║   ██║██║     ██╔══██║██╔══╝  ██║██╔═██╗ ██╔══██║
╚██████╔╝╚██████╔╝╚██████╗██║  ██║███████╗██║██║  ██╗██║  ██║
 ╚═════╝  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
{R}{DM}         ARP + Ping + Hostname Scanner  |  v2.0{R}
{CY}{"─"*65}{R}
""")

# ══════════════════════════════════════════════
#  ARP CACHE  (Windows: arp -a)
# ══════════════════════════════════════════════
def get_arp_cache():
    """Retourne dict {ip: mac} depuis le cache ARP local"""
    arp = {}
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                ip  = parts[0].strip()
                mac = parts[1].strip()
                try:
                    ipaddress.ip_address(ip)
                    if mac not in ("---", "ff-ff-ff-ff-ff-ff"):
                        arp[ip] = mac.upper()
                except ValueError:
                    pass
    except Exception:
        pass
    return arp

# ══════════════════════════════════════════════
#  PING
# ══════════════════════════════════════════════
def ping(ip, timeout=500):
    r = subprocess.run(
        ["ping", "-n", "1", "-w", str(timeout), str(ip)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return r.returncode == 0

# ══════════════════════════════════════════════
#  HOSTNAME
# ══════════════════════════════════════════════
def get_hostname(ip, timeout=1.0):
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(str(ip))[0]
    except Exception:
        return ""

# ══════════════════════════════════════════════
#  SCAN PRINCIPAL
# ══════════════════════════════════════════════
def scan_network(cidr, callback=None, stop_event=None):
    """
    Scanne le réseau :
      1. Charge le cache ARP  → détecte appareils même éteints
      2. Ping parallèle       → confirme si actif maintenant
      3. Hostname reverse DNS
    callback(result_dict) appelé pour chaque IP terminée
    """
    network  = ipaddress.ip_network(cidr, strict=False)
    hosts    = list(network.hosts())
    total    = len(hosts)
    gateway  = str(hosts[0])
    subnet   = str(network.netmask)
    arp_cache = get_arp_cache()

    results = []

    def process(ip):
        if stop_event and stop_event.is_set():
            return None
        ip_str = str(ip)
        mac      = arp_cache.get(ip_str, "")
        is_ping  = ping(ip_str)
        is_up    = is_ping or bool(mac)        # ARP OU ping
        hostname = get_hostname(ip_str) if is_up else ""

        rec = {
            "ip":       ip_str,
            "mac":      mac or "—",
            "hostname": hostname or "—",
            "ping":     is_ping,
            "arp":      bool(mac),
            "up":       is_up,
            "gateway":  ip_str == gateway,
        }
        if callback:
            callback(rec)
        return rec

    with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
        futs = {ex.submit(process, ip): ip for ip in hosts}
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            if r:
                results.append(r)

    return results, gateway, subnet

# ══════════════════════════════════════════════
#  TERMINAL  (style Kali live output)
# ══════════════════════════════════════════════
def terminal_scan(cidr):
    banner()
    print(f"  {CY}[*]{R} Réseau cible  : {B}{cidr}{R}")
    print(f"  {CY}[*]{R} Démarrage     : {datetime.now().strftime('%H:%M:%S')}")
    print(f"  {CY}[*]{R} Méthode       : ARP cache + ICMP ping + rDNS")
    print(f"\n  {DM}{'─'*63}{R}")
    print(f"  {B}{'IP':<18} {'MAC':<20} {'PING':<6} {'ARP':<5} {'HOSTNAME'}{R}")
    print(f"  {'─'*63}")

    count    = [0, 0]   # [up, down]
    all_res  = []
    lock     = threading.Lock()
    stop_evt = threading.Event()

    def cb(rec):
        with lock:
            all_res.append(rec)
            if rec["up"]:
                count[0] += 1
                if rec["gateway"]:
                    col, tag = YL, "[GW]"
                elif rec["arp"] and not rec["ping"]:
                    col, tag = MG, "[ARP]"
                else:
                    col, tag = RD, "[UP]"
                ping_s = f"{GR}✔{R}" if rec["ping"] else f"{DM}✘{R}"
                arp_s  = f"{GR}✔{R}" if rec["arp"]  else f"{DM}✘{R}"
                print(f"  {col}{rec['ip']:<18}{R} {DM}{rec['mac']:<20}{R} "
                      f"{ping_s:<6} {arp_s:<5} {CY}{rec['hostname']}{R}")
            else:
                count[1] += 1

    try:
        results, gateway, subnet = scan_network(cidr, callback=cb, stop_event=stop_evt)
    except KeyboardInterrupt:
        stop_evt.set()
        print(f"\n\n  {YL}[!] Scan interrompu{R}")

    available = sorted(
        [r["ip"] for r in all_res if not r["up"]],
        key=lambda x: ipaddress.ip_address(x)
    )

    print(f"\n  {'─'*63}")
    print(f"  {CY}[*]{R} Fin du scan   : {datetime.now().strftime('%H:%M:%S')}")
    print(f"  {RD}[+]{R} Appareils UP  : {B}{count[0]}{R}")
    print(f"  {GR}[+]{R} IPs libres    : {B}{len(available)}{R}")
    print(f"  {YL}[*]{R} Gateway       : {B}{gateway}{R}\n")

    if available:
        print(f"  {GR}{B}IPs disponibles :{R}")
        for ip in available:
            print(f"      {GR}→  {ip}{R}")
    else:
        print(f"  {YL}[!] Aucune IP disponible{R}")

    print(f"\n  {'─'*63}")

    # Sauvegarde txt
    fname = f"oucheikh_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(fname, "w", encoding="utf-8") as f:
        f.write(f"oucheikh — scan {cidr}  |  {datetime.now()}\n")
        f.write(f"Gateway : {gateway}  |  Subnet : {subnet}\n\n")
        f.write(f"{'IP':<18} {'MAC':<20} {'PING':<6} {'ARP':<5} {'HOSTNAME'}\n")
        f.write("─"*70 + "\n")
        for r in sorted(all_res, key=lambda x: ipaddress.ip_address(x["ip"])):
            f.write(f"{r['ip']:<18} {r['mac']:<20} "
                    f"{'oui' if r['ping'] else 'non':<6} "
                    f"{'oui' if r['arp'] else 'non':<5} {r['hostname']}\n")
        f.write(f"\nIPs disponibles:\n")
        for ip in available:
            f.write(f"  {ip}\n")
    print(f"\n  {DM}[💾] Rapport sauvegardé : {fname}{R}\n")

    return all_res, available, gateway, subnet

# ══════════════════════════════════════════════
#  GUI  (dark pro — s'ouvre après terminal)
# ══════════════════════════════════════════════
class OucheikhGUI:
    def __init__(self, root, results=None, available=None, gateway="", subnet="", cidr=""):
        self.root      = root
        self.results   = results or []
        self.available = available or []
        self.gateway   = gateway
        self.subnet    = subnet
        self.cidr      = cidr
        self.filter    = "all"
        self.stop_evt  = threading.Event()

        root.title("oucheikh — Network Scanner v2.0")
        root.configure(bg="#0d1117")
        root.minsize(900, 600)
        self._style()
        self._build()

        if self.results:
            self._populate(self.results)

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("Treeview",
            background="#0d1117", fieldbackground="#0d1117",
            foreground="#c9d1d9", rowheight=26,
            font=("Consolas", 9), borderwidth=0)
        s.configure("Treeview.Heading",
            background="#161b22", foreground="#58a6ff",
            font=("Consolas", 9, "bold"), relief="flat")
        s.map("Treeview",
            background=[("selected", "#1f6feb")],
            foreground=[("selected", "#ffffff")])
        s.configure("TScrollbar", background="#161b22",
            troughcolor="#0d1117", borderwidth=0)
        s.configure("TCombobox", fieldbackground="#161b22",
            background="#161b22", foreground="#c9d1d9",
            selectbackground="#1f6feb")
        s.configure("TSeparator", background="#21262d")

    def _build(self):
        # ── Header ──
        hdr = tk.Frame(self.root, bg="#161b22", pady=0)
        hdr.pack(fill="x")

        tk.Label(hdr, text=" oucheikh",
            font=("Consolas", 15, "bold"),
            bg="#161b22", fg="#58a6ff", pady=10).pack(side="left", padx=16)
        tk.Label(hdr, text="Network Scanner v2.0  |  ARP + Ping + Hostname",
            font=("Consolas", 8), bg="#161b22", fg="#484f58").pack(side="left")

        # Bouton IPv4
        self.btn_cfg = tk.Button(hdr, text="  🖥  Configurer IP  ",
            command=self._open_ipv4,
            bg="#238636", fg="#ffffff", font=("Consolas", 9, "bold"),
            relief="flat", cursor="hand2", pady=6,
            state="normal" if self.available else "disabled")
        self.btn_cfg.pack(side="right", padx=12, pady=8)

        tk.Button(hdr, text="  ↺  Nouveau scan  ",
            command=self._new_scan_dialog,
            bg="#1f6feb", fg="#ffffff", font=("Consolas", 9, "bold"),
            relief="flat", cursor="hand2", pady=6).pack(side="right", padx=4, pady=8)

        # ── Stats bar ──
        stats = tk.Frame(self.root, bg="#0d1117", pady=6)
        stats.pack(fill="x", padx=16)
        self.lbl_cidr    = self._chip(stats, "Réseau",      self.cidr,              "#58a6ff", 0)
        self.lbl_gw      = self._chip(stats, "Gateway",     self.gateway,           "#d29922", 1)
        self.lbl_total   = self._chip(stats, "Total",       str(len(self.results)), "#8b949e", 2)
        self.lbl_up      = self._chip(stats, "UP",          "—",                    "#f85149", 3)
        self.lbl_free    = self._chip(stats, "Disponibles", str(len(self.available)),"#3fb950", 4)

        ttk.Separator(self.root).pack(fill="x")

        # ── Toolbar ──
        tb = tk.Frame(self.root, bg="#161b22", pady=6)
        tb.pack(fill="x", padx=16)

        tk.Label(tb, text="Filtre :", bg="#161b22",
            fg="#8b949e", font=("Consolas", 8)).pack(side="left")
        for txt, val, col in [("Tous","all","#8b949e"),
                               ("UP ❌","up","#f85149"),
                               ("Libres ✅","down","#3fb950"),
                               ("Gateway","gw","#d29922")]:
            tk.Button(tb, text=txt, command=lambda v=val: self._set_filter(v),
                bg="#21262d", fg=col, font=("Consolas", 8),
                relief="flat", padx=10, cursor="hand2").pack(side="left", padx=3)

        # Search
        tk.Label(tb, text="  Recherche :", bg="#161b22",
            fg="#8b949e", font=("Consolas", 8)).pack(side="left", padx=(12,0))
        self.search_var = tk.StringVar()
        self.search_var.trace("w", lambda *a: self._apply_filter())
        tk.Entry(tb, textvariable=self.search_var,
            bg="#21262d", fg="#c9d1d9", insertbackground="#c9d1d9",
            relief="flat", font=("Consolas", 9), width=18, bd=4
        ).pack(side="left", padx=6)

        # Progress bar (cachée au départ)
        self.progress = ttk.Progressbar(self.root, mode="determinate")
        self.lbl_prog = tk.Label(self.root, text="",
            bg="#0d1117", fg="#484f58", font=("Consolas", 8))

        # ── Table ──
        frm = tk.Frame(self.root, bg="#0d1117")
        frm.pack(fill="both", expand=True, padx=16, pady=8)

        cols = ("IP", "MAC", "Ping", "ARP", "Hostname", "Statut")
        self.tree = ttk.Treeview(frm, columns=cols, show="headings")
        widths = [140, 160, 60, 60, 240, 110]
        for col, w in zip(cols, widths):
            self.tree.heading(col, text=col,
                command=lambda c=col: self._sort(c))
            self.tree.column(col, width=w, anchor="center")

        self.tree.tag_configure("gateway", foreground="#d29922")
        self.tree.tag_configure("up",      foreground="#f85149")
        self.tree.tag_configure("arp_only",foreground="#bc8cff")
        self.tree.tag_configure("down",    foreground="#3fb950")
        self.tree.tag_configure("odd",     background="#0d1117")
        self.tree.tag_configure("even",    background="#161b22")

        sb_y = ttk.Scrollbar(frm, orient="vertical",   command=self.tree.yview)
        sb_x = ttk.Scrollbar(frm, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=sb_y.set, xscrollcommand=sb_x.set)
        sb_y.pack(side="right",  fill="y")
        sb_x.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)

        # Double-clic → détails
        self.tree.bind("<Double-1>", self._show_details)

        # Status bar
        self.statusbar = tk.Label(self.root,
            text="  Prêt", bg="#161b22", fg="#484f58",
            font=("Consolas", 8), anchor="w", pady=4)
        self.statusbar.pack(fill="x", side="bottom")

        self._all_rows = []

    def _chip(self, parent, label, value, color, col):
        frm = tk.Frame(parent, bg="#161b22", padx=10, pady=4)
        frm.grid(row=0, column=col, padx=5)
        tk.Label(frm, text=label, bg="#161b22",
            fg="#484f58", font=("Consolas", 7)).pack()
        lbl = tk.Label(frm, text=value, bg="#161b22",
            fg=color, font=("Consolas", 11, "bold"))
        lbl.pack()
        return lbl

    def _populate(self, results):
        self.tree.delete(*self.tree.get_children())
        self._all_rows = []
        up = 0
        for i, r in enumerate(sorted(results,
                key=lambda x: ipaddress.ip_address(x["ip"]))):
            if r["up"]: up += 1
            if r["gateway"]:   tag = "gateway"
            elif r["arp"] and not r["ping"]: tag = "arp_only"
            elif r["up"]:      tag = "up"
            else:              tag = "down"

            statut = ("🟡 Gateway"    if r["gateway"]
                      else "🔴 UP"    if r["ping"]
                      else "🟣 ARP"   if r["arp"]
                      else "🟢 Libre")
            row = (r["ip"], r["mac"], "✔" if r["ping"] else "✘",
                   "✔" if r["arp"] else "✘", r["hostname"], statut)
            self._all_rows.append((row, tag, r))
            self.tree.insert("", "end", values=row, tags=(tag,))

        self.lbl_up.config(text=str(up))
        self.lbl_free.config(text=str(len(self.available)))
        self.lbl_total.config(text=str(len(results)))
        self.statusbar.config(
            text=f"  {len(results)} hôtes scannés  |  {up} UP  |  {len(self.available)} libres")

    def _set_filter(self, val):
        self.filter = val
        self._apply_filter()

    def _apply_filter(self):
        q = self.search_var.get().lower()
        self.tree.delete(*self.tree.get_children())
        for row, tag, r in self._all_rows:
            if self.filter == "up"   and not r["up"]:      continue
            if self.filter == "down" and r["up"]:          continue
            if self.filter == "gw"   and not r["gateway"]: continue
            if q and not any(q in str(v).lower() for v in row): continue
            self.tree.insert("", "end", values=row, tags=(tag,))

    def _sort(self, col):
        rows = [(self.tree.set(k, col), k) for k in self.tree.get_children("")]
        rows.sort()
        for i, (_, k) in enumerate(rows):
            self.tree.move(k, "", i)

    def _show_details(self, event):
        sel = self.tree.selection()
        if not sel: return
        vals = self.tree.item(sel[0], "values")
        ip = vals[0]
        rec = next((r for _, _, r in self._all_rows if r["ip"] == ip), None)
        if not rec: return
        win = tk.Toplevel(self.root)
        win.title(f"Détails — {ip}")
        win.configure(bg="#0d1117")
        win.resizable(False, False)
        fields = [
            ("IP Address",  rec["ip"]),
            ("MAC Address", rec["mac"]),
            ("Hostname",    rec["hostname"]),
            ("Ping (ICMP)", "✔ Répond" if rec["ping"] else "✘ Ne répond pas"),
            ("ARP cache",   "✔ Présent" if rec["arp"]  else "✘ Absent"),
            ("Statut",      "Gateway" if rec["gateway"] else "UP" if rec["up"] else "Libre"),
        ]
        for i, (k, v) in enumerate(fields):
            tk.Label(win, text=k+":", bg="#0d1117", fg="#484f58",
                font=("Consolas", 9), anchor="e", width=14).grid(
                row=i, column=0, padx=(16,4), pady=5, sticky="e")
            tk.Label(win, text=v, bg="#0d1117", fg="#58a6ff",
                font=("Consolas", 10, "bold"), anchor="w").grid(
                row=i, column=1, padx=(0,16), sticky="w")
        tk.Button(win, text="Fermer", command=win.destroy,
            bg="#21262d", fg="#c9d1d9", font=("Consolas", 9),
            relief="flat", padx=12, cursor="hand2").grid(
            row=len(fields), column=0, columnspan=2, pady=12)

    def _open_ipv4(self):
        if not self.available:
            messagebox.showinfo("Info", "Aucune IP disponible !")
            return
        open_ipv4_window(self.available, self.gateway, self.subnet)

    def _new_scan_dialog(self):
        win = tk.Toplevel(self.root)
        win.title("Nouveau scan")
        win.configure(bg="#0d1117")
        win.resizable(False, False)
        win.grab_set()

        tk.Label(win, text="Réseau CIDR :", bg="#0d1117",
            fg="#8b949e", font=("Consolas", 9)).pack(padx=24, pady=(16,4), anchor="w")
        entry = tk.Entry(win, font=("Consolas", 11), width=24,
            bg="#161b22", fg="#58a6ff", insertbackground="#58a6ff",
            relief="flat", bd=6)
        entry.insert(0, self.cidr or "192.168.1.0/24")
        entry.pack(padx=24)

        frm_b = tk.Frame(win, bg="#0d1117")
        frm_b.pack(pady=16, padx=24, fill="x")

        def launch():
            cidr = entry.get().strip()
            try: ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                messagebox.showerror("Erreur", "CIDR invalide !", parent=win)
                return
            win.destroy()
            self._run_scan(cidr)

        tk.Button(frm_b, text="Scanner", command=launch,
            bg="#238636", fg="#fff", font=("Consolas", 9, "bold"),
            relief="flat", padx=16, cursor="hand2").pack(side="right")
        tk.Button(frm_b, text="Annuler", command=win.destroy,
            bg="#21262d", fg="#c9d1d9", font=("Consolas", 9),
            relief="flat", padx=16, cursor="hand2").pack(side="right", padx=8)

    def _run_scan(self, cidr):
        self.cidr = cidr
        self.results.clear()
        self.available.clear()
        self._all_rows.clear()
        self.tree.delete(*self.tree.get_children())
        self.stop_evt.clear()

        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return
        total = network.num_addresses - 2
        self.progress["maximum"] = total
        self.progress["value"]   = 0
        self.progress.pack(fill="x", padx=16, pady=(0,2))
        self.lbl_prog.pack()

        self.lbl_cidr.config(text=cidr)
        self.btn_cfg.config(state="disabled")
        done = [0]
        lock = threading.Lock()

        def cb(rec):
            with lock:
                self.results.append(rec)
                if not rec["up"]: self.available.append(rec["ip"])
                done[0] += 1
                self.root.after(0, self._add_live_row, rec, done[0], total)

        def worker():
            _, gw, sn = scan_network(cidr, callback=cb, stop_event=self.stop_evt)
            self.gateway = gw
            self.subnet  = sn
            self.root.after(0, self._scan_finished)

        threading.Thread(target=worker, daemon=True).start()

    def _add_live_row(self, r, done, total):
        if r["gateway"]:   tag = "gateway"
        elif r["arp"] and not r["ping"]: tag = "arp_only"
        elif r["up"]:      tag = "up"
        else:              tag = "down"
        statut = ("🟡 Gateway" if r["gateway"]
                  else "🔴 UP"   if r["ping"]
                  else "🟣 ARP"  if r["arp"]
                  else "🟢 Libre")
        row = (r["ip"], r["mac"], "✔" if r["ping"] else "✘",
               "✔" if r["arp"] else "✘", r["hostname"], statut)
        self._all_rows.append((row, tag, r))
        self.tree.insert("", "end", values=row, tags=(tag,))
        self.progress["value"] = done
        pct = int(done / total * 100)
        self.lbl_prog.config(text=f"  Scan en cours… {done}/{total}  ({pct}%)")
        up = sum(1 for _, _, rx in self._all_rows if rx["up"])
        self.lbl_up.config(text=str(up))
        self.lbl_free.config(text=str(sum(1 for _, _, rx in self._all_rows if not rx["up"])))
        self.lbl_total.config(text=str(done))
        self.lbl_gw.config(text=self.gateway)

    def _scan_finished(self):
        self.progress.pack_forget()
        self.lbl_prog.pack_forget()
        if self.available:
            self.btn_cfg.config(state="normal")
        self.statusbar.config(
            text=f"  Scan terminé — {len(self.results)} hôtes  |  "
                 f"{sum(1 for r in self.results if r['up'])} UP  |  "
                 f"{len(self.available)} libres")

# ══════════════════════════════════════════════
#  FENÊTRE TCP/IPv4
# ══════════════════════════════════════════════
def open_ipv4_window(available_ips, gateway, subnet):
    win = tk.Toplevel()
    win.title("Propriétés : Protocole Internet version 4 (TCP/IPv4)")
    win.resizable(False, False)
    win.configure(bg="#f0f0f0")

    frame_top = tk.Frame(win, bg="#f0f0f0", padx=12, pady=10)
    frame_top.pack(fill="x")
    tk.Label(frame_top, text="Général", font=("Segoe UI", 9, "bold"),
        bg="#f0f0f0").pack(anchor="w")
    tk.Label(frame_top,
        text="Les paramètres IP peuvent être déterminés automatiquement\n"
             "si votre réseau le permet.",
        font=("Segoe UI", 8), bg="#f0f0f0", justify="left", fg="#333").pack(anchor="w", pady=(4,0))

    ttk.Separator(win).pack(fill="x", padx=10)
    body = tk.Frame(win, bg="#f0f0f0", padx=16, pady=8)
    body.pack(fill="x")

    tk.Radiobutton(body, text="Obtenir une adresse IP automatiquement",
        bg="#f0f0f0", font=("Segoe UI", 9)).grid(row=0, column=0, columnspan=2, sticky="w")
    tk.Radiobutton(body, text="Utiliser l'adresse IP suivante :",
        bg="#f0f0f0", font=("Segoe UI", 9), value=1).grid(row=1, column=0, columnspan=2, sticky="w")

    def lbl(text, row):
        tk.Label(body, text=text, bg="#f0f0f0", font=("Segoe UI", 9),
            anchor="w", width=28).grid(row=row, column=0, sticky="w", pady=3, padx=(16,0))

    def ent(row, val=""):
        e = tk.Entry(body, font=("Courier New", 9), width=20,
            relief="sunken", bd=1, bg="white")
        e.grid(row=row, column=1, sticky="w", pady=3)
        if val: e.insert(0, val)
        return e

    lbl("Adresse IP :", 2);          e_ip   = ent(2, available_ips[0] if available_ips else "")
    lbl("Masque de sous-réseau :", 3); e_mask = ent(3, subnet)
    lbl("Passerelle par défaut :", 4); e_gw   = ent(4, gateway)

    ttk.Separator(body).grid(row=5, column=0, columnspan=2, sticky="ew", pady=8)

    tk.Radiobutton(body, text="Obtenir les adresses DNS automatiquement",
        bg="#f0f0f0", font=("Segoe UI", 9)).grid(row=6, column=0, columnspan=2, sticky="w")
    tk.Radiobutton(body, text="Utiliser l'adresse de serveur DNS suivante :",
        bg="#f0f0f0", font=("Segoe UI", 9), value=1).grid(row=7, column=0, columnspan=2, sticky="w")
    lbl("Serveur DNS préféré :", 8);    e_dns1 = ent(8, gateway)
    lbl("Serveur DNS auxiliaire :", 9); e_dns2 = ent(9)

    ttk.Separator(win).pack(fill="x", padx=10)

    pick = tk.Frame(win, bg="#f0f0f0", padx=16, pady=6)
    pick.pack(fill="x")
    tk.Label(pick, text="Choisir une IP disponible :", bg="#f0f0f0",
        font=("Segoe UI", 9, "bold")).pack(side="left")
    combo = ttk.Combobox(pick, values=available_ips, state="readonly",
        font=("Courier New", 9), width=18)
    combo.pack(side="left", padx=8)
    if available_ips: combo.current(0)
    combo.bind("<<ComboboxSelected>>", lambda e: (
        e_ip.delete(0, tk.END), e_ip.insert(0, combo.get())))

    btns = tk.Frame(win, bg="#f0f0f0", padx=16, pady=10)
    btns.pack(fill="x")

    def ok():
        messagebox.showinfo("✅ Configuration",
            f"IP Address : {e_ip.get()}\n"
            f"Subnet Mask: {e_mask.get()}\n"
            f"Gateway    : {e_gw.get()}\n"
            f"DNS préféré: {e_dns1.get()}")
        win.destroy()

    tk.Button(btns, text="OK", width=10, command=ok,
        bg="#0078d4", fg="white", font=("Segoe UI", 9),
        relief="flat", cursor="hand2").pack(side="right", padx=4)
    tk.Button(btns, text="Annuler", width=10, command=win.destroy,
        font=("Segoe UI", 9), relief="flat").pack(side="right", padx=4)
    win.grab_set()

# ══════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════
if __name__ == "__main__":
    while True:
        banner()
        print(f"  {CY}[1]{R}  Lancer un scan réseau")
        print(f"  {CY}[2]{R}  Quitter")
        choice = input(f"\n  {B}oucheikh{R} > ").strip()

        if choice == "2":
            print(f"\n  {GR}Au revoir !{R}\n")
            break

        if choice != "1":
            continue

        cidr = input(f"\n  {CY}[?]{R} Réseau CIDR (ex: 192.168.1.0/24) : ").strip()
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            print(f"  {RD}[!] Format invalide !{R}")
            time.sleep(1.5)
            continue

        # ── Terminal scan ──
        results, available, gateway, subnet = terminal_scan(cidr)

        print(f"\n  {CY}[?]{R} Ouvrir l'interface graphique ? {DM}(o/n){R} ", end="")
        ans = input().strip().lower()
        if ans in ("o", "oui", "y", "yes", ""):
            root = tk.Tk()
            app  = OucheikhGUI(root,
                results=results, available=available,
                gateway=gateway, subnet=subnet, cidr=cidr)
            root.mainloop()

        print(f"\n  {CY}[?]{R} Nouveau scan ? {DM}(o/n){R} ", end="")
        if input().strip().lower() not in ("o", "oui", "y", "yes", ""):
            print(f"\n  {GR}Au revoir !{R}\n")
            break
