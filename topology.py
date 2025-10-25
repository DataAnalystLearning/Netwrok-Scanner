# topology.py
import tkinter as tk
from tkinter import filedialog, messagebox
import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg, NavigationToolbar2Tk
import matplotlib.patches as patches
import logging
import re
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

def keyword_in(text: str, keywords: List[str]) -> bool:
    """Safe substring match using word boundaries."""
    if not text:
        return False
    text = text.lower()
    pattern = r'\b(' + '|'.join(re.escape(k.lower()) for k in keywords) + r')\b'
    return bool(re.search(pattern, text))

def get_vendor_from_oui(mac: str) -> str:
    """Extract vendor category from MAC address OUI."""
    if not mac or mac == "N/A":
        return ""
    oui_map = {
        "00:1B:63": "apple", "00:1F:F3": "apple", "B8:27:EB": "raspberrypi",
        "D8:3A:DD": "raspberrypi", "DC:A6:32": "raspberrypi",
        "9C:57:BC": "eero", "B4:75:0E": "eero", "BC:46:99": "eero",
        "AC:DE:48": "android", "78:E3:DE": "iphone", "F0:27:2D": "ring",
        "18:58:3B": "sky", "40:A6:D9": "iphone", "28:CF:E9": "iphone",
        "30:3A:64": "printer",  # Brother
        "A0:9F:91": "firewall", "B4:FB:E4": "switch",  # Example switches
        "64:BC:0C": "server",   # Dell
        "F4:15:63": "windows",  # Microsoft Surface
    }
    # Normalize MAC
    clean_mac = mac.replace('-', ':').upper()
    prefix = ':'.join(clean_mac.split(':')[:3])
    return oui_map.get(prefix, "")

def get_device_category(dtype: str, mac: str = "") -> dict:
    """Return color and shape based on device type and MAC."""
    dtype = (dtype or "").lower()
    vendor = get_vendor_from_oui(mac)

    # Specific known vendors override type
    if "iphone" in vendor or "apple" in vendor:
        return {"color": "cyan", "shape": "^", "label": "iPhone"}
    if "raspberrypi" in vendor:
        return {"color": "darkgreen", "shape": "o", "label": "Raspberry Pi"}
    if "sky" in vendor:
        return {"color": "steelblue", "shape": "s", "label": "Sky Q"}

    # By device type
    if keyword_in(dtype, ["router", "gateway", "firewall", "edge", "ubnt", "pfsense", "openwrt", "asus", "netgear", "dlink"]):
        return {"color": "red", "shape": "s", "label": "Router"}
    if keyword_in(dtype, ["switch", "managed", "unifi", "poe", "edge", "cisco"]):
        return {"color": "orange", "shape": "H", "label": "Switch"}
    if keyword_in(dtype, ["access point", "ap", "unifi ap", "mesh", "wifi", "wlan"]):
        return {"color": "goldenrod", "shape": "^", "label": "Access Point"}
    if keyword_in(dtype, ["printer", "hp", "brother", "epson", "canon", "lexmark"]):
        return {"color": "purple", "shape": "P", "label": "Printer"}
    if keyword_in(dtype, ["camera", "cctv", "sony", "axis", "hikvision", "dahua", "nest", "ring", "arlo"]):
        return {"color": "pink", "shape": "v", "label": "Camera"}
    if keyword_in(dtype, ["mobile", "phone", "android", "tablet", "smartphone"]):
        return {"color": "lightcoral", "shape": "^", "label": "Mobile"}
    if keyword_in(dtype, ["iphone", "ipad", "apple tv", "airpod", "homepod"]):
        return {"color": "cyan", "shape": "^", "label": "Apple"}
    if keyword_in(dtype, ["windows", "pc", "desktop", "laptop", "surface"]):
        return {"color": "blue", "shape": "o", "label": "Windows"}
    if keyword_in(dtype, ["server", "nas", "qnap", "synology", "storage"]):
        return {"color": "limegreen", "shape": "D", "label": "Server"}
    if keyword_in(dtype, ["linux", "ubuntu", "debian", "centos", "raspberrypi", "kali"]):
        return {"color": "darkgreen", "shape": "o", "label": "Linux"}
    if keyword_in(dtype, ["tv", "chromecast", "fire tv", "apple tv", "roku"]):
        return {"color": "slategray", "shape": "s", "label": "TV"}

    # Generic fallback
    return {"color": "skyblue", "shape": "o", "label": "Device"}

def find_network_center(scan_results: List[Dict]) -> Optional[str]:
    """Find most connected device using safe keyword matching."""
    if not scan_results:
        return None
    scores = {}
    for dev in scan_results:
        ip = dev.get("ip")
        if not ip:
            continue
        dtype = (dev.get("device_type") or "").lower()
        ports = len(dev.get("open_ports", [])) * 5

        if keyword_in(dtype, ["router", "gateway", "firewall"]):
            ports += 50
        elif keyword_in(dtype, ["switch", "managed"]):
            ports += 40
        if ip.endswith((".1", ".254", ".253")):
            ports += 10

        scores[ip] = ports

    return max(scores, key=scores.get) if scores else None

def create_network_graph(scan_results: List[Dict], center_ip: str) -> nx.Graph:
    logger.info(f"create_network_graph: received {len(scan_results)} devices")
    G = nx.Graph()

    if not scan_results:
        logger.error("No scan results to display")
        return G

    if not center_ip:
        center_ip = scan_results[0].get("ip") if scan_results else None
        logger.warning(f"No center IP. Using {center_ip}")

    if not center_ip:
        logger.error("No valid center IP found")
        return G

    # Add nodes
    for dev in scan_results:
        ip = dev.get("ip")
        if not ip:
            logger.debug(f"Skipping device with no IP: {dev}")
            continue

        dtype = dev.get("device_type", "")
        mac = dev.get("mac", "N/A")
        cat = get_device_category(dtype, mac)

        logger.debug(f"mPidMapping: {ip} → Type='{dtype}' MAC={mac} → Color={cat['color']}, Shape={cat['shape']}")

        G.add_node(ip, device=dev, color=cat["color"], shape=cat["shape"])

    logger.info(f"Added {len(G.nodes)} nodes to graph")

    # Add edges
    if center_ip not in G:
        logger.warning(f"Center IP {center_ip} not in scan results. Adding as node.")
        G.add_node(center_ip, device={}, color="red", shape='s')

    for node in G.nodes():
        if node == center_ip:
            continue
        # Latency
        latency = 50
        for d in scan_results:
            if d.get("ip") == node:
                lat = d.get("latency_ms")
                if isinstance(lat, (int, float)):
                    latency = float(lat)
                break

        # Edge color
        if latency < 10:
            edge_color = "limegreen"
        elif latency < 50:
            edge_color = "green"
        elif latency < 100:
            edge_color = "orange"
        else:
            edge_color = "red"

        G.add_edge(center_ip, node, color=edge_color)

    logger.info(f"Graph complete: {len(G.nodes)} nodes, {len(G.edges)} edges")
    return G

class TopologyMap:
    def __init__(self, root, scan_results):
        self.root = root
        self.window = tk.Toplevel(root)
        self.window.title("Network Topology Map")
        self.window.geometry("1200x800")
        self.scan_results = scan_results

        center_ip = find_network_center(scan_results) or (scan_results[0]["ip"] if scan_results else None)
        if not center_ip:
            messagebox.showwarning("No Data", "No devices to display.")
            self.window.destroy()
            return

        self.G = create_network_graph(scan_results, center_ip)
        if not self.G or len(self.G.nodes) == 0:
            messagebox.showerror("Empty", "No nodes generated.")
            self.window.destroy()
            return

        self.fig = plt.figure(figsize=(12, 9))
        self.ax = self.fig.add_subplot(111)
        self.ax.clear()

        self.pos = self._compute_layout(center_ip)

        # Draw nodes by shape group
        shape_groups = {}
        for node in self.G.nodes():
            s = self.G.nodes[node].get('shape', 'o')
            shape_groups.setdefault(s, []).append(node)

        # Grouped node drawing
        for shape, nodes in shape_groups.items():
            node_colors = [self.G.nodes[n]['color'] for n in nodes]
            nx.draw_networkx_nodes(
                self.G, self.pos, nodelist=nodes,
                node_shape=shape,
                node_color=node_colors,
                node_size=600,
                edgecolors='black',
                linewidths=1
            )

        # Edges
        edge_colors = [self.G[u][v]['color'] for u, v in self.G.edges]
        nx.draw_networkx_edges(self.G, self.pos, edge_color=edge_colors, width=2.5, alpha=0.8)

        # Labels
        labels = {node: node for node in self.G.nodes()}
        nx.draw_networkx_labels(self.G, self.pos, labels, font_size=9, font_weight='bold')

        self._add_legends()
        self.ax.set_title(f"Network Topology • Center: {center_ip}", fontsize=14)
        self.ax.axis('off')
        plt.tight_layout()

        self.canvas = FigureCanvasTkAgg(self.fig, master=self.window)
        self.canvas.draw()

        # Toolbar
        toolbar_frame = tk.Frame(self.window)
        toolbar_frame.pack(side=tk.BOTTOM, fill=tk.X)

        nav_toolbar = NavigationToolbar2Tk(self.canvas, toolbar_frame)
        nav_toolbar.update()
        nav_toolbar.pack(side=tk.LEFT)

        # Custom buttons
        btn_frame = tk.Frame(toolbar_frame)
        btn_frame.pack(side=tk.RIGHT, padx=2)
        tk.Button(btn_frame, text="Refresh", command=self._refresh, bg="lightblue", font=("Arial", 9)).pack(side=tk.LEFT, padx=2)
        tk.Button(btn_frame, text="Export Hi-Res PNG", command=self._export, bg="lightgreen", font=("Arial", 9)).pack(side=tk.LEFT, padx=2)

        self.canvas.get_tk_widget().pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        # Tooltip
        self.tooltip = None
        self.tooltip_timer = None
        self.canvas.mpl_connect("motion_notify_event", self._on_hover)

    def _compute_layout(self, center_ip: str):
        """Radial shell layout."""
        outer_nodes = [n for n in self.G.nodes() if n != center_ip]
        pos = {center_ip: (0, 0)}
        if outer_nodes:
            import math
            angle_step = 2 * math.pi / len(outer_nodes)
            radius = 2.0
            for i, node in enumerate(outer_nodes):
                theta = i * angle_step
                pos[node] = (radius * math.cos(theta), radius * math.sin(theta))
        return pos

    def _add_legends(self):
        legend_items = [
            patches.Patch(color='red', label='Router'),
            patches.Patch(color='orange', label='Switch'),
            patches.Patch(color='goldenrod', label='AP'),
            patches.Patch(color='purple', label='Printer'),
            patches.Patch(color='pink', label='Camera'),
            patches.Patch(color='lightcoral', label='Mobile'),
            patches.Patch(color='cyan', label='iPhone/iPad'),
            patches.Patch(color='blue', label='Windows'),
            patches.Patch(color='darkgreen', label='Linux/Pi'),
            patches.Patch(color='steelblue', label='Sky Q'),
            patches.Patch(color='skyblue', label='Unknown')
        ]
        latency_items = [
            patches.Patch(color='limegreen', label='Fast (<10ms)'),
            patches.Patch(color='green', label='Good (10-50ms)'),
            patches.Patch(color='orange', label='Medium (50-100ms)'),
            patches.Patch(color='red', label='Slow (>100ms)')
        ]
        self.ax.legend(handles=legend_items + latency_items, loc='upper right', fontsize=8, ncol=2)

    def _on_hover(self, event):
        if self.tooltip_timer:
            self.window.after_cancel(self.tooltip_timer)
            self.tooltip_timer = None

        if event.inaxes != self.ax:
            self._hide_tooltip()
            return

        for node, (x, y) in self.pos.items():
            if abs(event.xdata - x) < 0.1 and abs(event.ydata - y) < 0.1:
                self.tooltip_timer = self.window.after(500, lambda: self._show_tooltip(event, node))
                return
        self._hide_tooltip()

    def _show_tooltip(self, event, node):
        self._hide_tooltip()
        dev = self.G.nodes[node].get("device", {}) or {}
        if not isinstance(dev, dict):
            dev = {}

        def s(v): return str(v) if v not in [None, "None"] else "N/A"

        ports = dev.get("open_ports", [])
        port_list = ", ".join(map(str, sorted(ports))) if ports else "None"
        hostname = s(dev.get("hostname", "Unknown"))
        if " (mDNS)" in hostname:
            hostname = hostname.replace(" (mDNS)", "")

        info = (
            f"IP: {s(dev.get('ip'))}\n"
            f"Host: {hostname}\n"
            f"MAC: {s(dev.get('mac'))}\n"
            f"Type: {s(dev.get('device_type'))}\n"
            f"OS: {s(dev.get('os', 'Unknown'))}\n"
            f"Latency: {s(dev.get('latency_ms'))} ms\n"
            f"Ports: {port_list}"
        )

        self.tooltip = tk.Toplevel(self.window)
        self.tooltip.overrideredirect(True)
        self.tooltip.attributes('-topmost', True)
        x_abs = self.window.winfo_pointerx() + 10
        y_abs = self.window.winfo_pointery() + 10
        self.tooltip.geometry(f"+{x_abs}+{y_abs}")
        label = tk.Label(self.tooltip, text=info, justify=tk.LEFT, bg="lightyellow", font=("Courier", 9), relief="solid", borderwidth=1)
        label.pack()

    def _hide_tooltip(self):
        if self.tooltip_timer:
            self.window.after_cancel(self.tooltip_timer)
            self.tooltip_timer = None
        if self.tooltip:
            self.tooltip.destroy()
            self.tooltip = None

    def _refresh(self):
        self.window.destroy()
        launch_topology_map(self.root, self.scan_results)

    def _export(self):
        file = filedialog.asksaveasfilename(
            title="Export High-Res Map",
            defaultextension=".png",
            filetypes=[
                ("PNG", "*.png"),
                ("PDF", "*.pdf"),
                ("SVG", "*.svg"),
                ("All Files", "*.*")
            ]
        )
        if file:
            try:
                self.fig.savefig(file, dpi=300, bbox_inches='tight', facecolor='white')
                messagebox.showinfo("Success", f"Saved to:\n{file}")
            except Exception as e:
                messagebox.showerror("Export Failed", f"Save error:\n{str(e)}")

def launch_topology_map(root, scan_results, switches=None, show_labels=True):
    if not scan_results or not isinstance(scan_results, list) or len(scan_results) == 0:
        messagebox.showwarning("No Data", "No scan results. Run scan and analyze first.")
        return
    TopologyMap(root, scan_results)