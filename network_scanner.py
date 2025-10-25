import tkinter as tk
from tkinter import ttk, messagebox
import logging
import ipaddress
from typing import Optional, List
import threading
import os
import sys

# === Setup Logging ===
try:
    log_dir = os.path.join(os.path.expanduser("~"), "network_scanner_logs")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "network_scanner.log")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler()
        ]
    )
    logger = logging.getLogger(__name__)
except Exception as e:
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(__name__)
    logger.warning(f"Logging setup failed: {e}")

from scanning import NetworkScanner
from topology import launch_topology_map

class NetworkScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Scanner")
        self.scanner = None
        self.alive_hosts: List[str] = []
        self.cancel_scan = False
        self.setup_gui()

        logger.info("Network scanner GUI initialized")

    def setup_gui(self):
        input_frame = ttk.Frame(self.root)
        input_frame.pack(padx=10, pady=10, fill="x")

        ttk.Label(input_frame, text="Network Range (CIDR):").grid(row=0, column=0, padx=5, pady=5)
        self.network_entry = ttk.Entry(input_frame)
        self.network_entry.insert(0, "192.168.4.0/24") 
        self.network_entry.grid(row=0, column=1, padx=5, pady=5)

        ttk.Label(input_frame, text="Ports (comma-separated):").grid(row=0, column=2, padx=5, pady=5)
        self.ports_entry = ttk.Entry(input_frame)
        self.ports_entry.insert(0, "22,53,80,443,5353,1900,8080,5000,7000,161")
        self.ports_entry.grid(row=0, column=3, padx=5, pady=5)
        
        ttk.Label(input_frame, text="Scan Type:").grid(row=0, column=4, padx=5, pady=5)
        self.scan_type = tk.StringVar(value="ping")
        scan_types = ["ping", "arp", "comprehensive", "network"]
        self.scan_type_dropdown = ttk.Combobox(input_frame, textvariable=self.scan_type, values=scan_types, state="readonly")
        self.scan_type_dropdown.grid(row=0, column=5, padx=5, pady=5)

        self.use_mdns = tk.BooleanVar(value=False)
        ttk.Checkbutton(input_frame, text="Use mDNS", variable=self.use_mdns).grid(row=0, column=6, padx=5, pady=5)
        
        # Add a debug checkbox in the setup_gui method
        self.debug_mode = tk.BooleanVar(value=False)
        ttk.Checkbutton(input_frame, text="Debug Mode", variable=self.debug_mode).grid(row=0, column=11, padx=5, pady=5)

        self.scan_button = ttk.Button(input_frame, text="Scan", command=self.run_scan)
        self.scan_button.grid(row=0, column=7, padx=5, pady=5)

        self.cancel_button = ttk.Button(input_frame, text="Cancel", command=self.cancel_current_scan, state="disabled")
        self.cancel_button.grid(row=0, column=8, padx=5, pady=5)

        self.analyze_button = ttk.Button(input_frame, text="Analyze", command=self.analyze_hosts, state="disabled")
        self.analyze_button.grid(row=0, column=9, padx=5, pady=5)

        self.topology_button = ttk.Button(input_frame, text="Show Topology", command=self.show_topology, state="disabled")
        self.topology_button.grid(row=0, column=10, padx=5, pady=5)

        self.progress = ttk.Progressbar(self.root, mode="determinate")
        self.progress.pack(fill="x", padx=10, pady=5)

        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(self.root, textvariable=self.status_var).pack(pady=5)

        self.tree = ttk.Treeview(self.root, columns=("IP", "Hostname", "MAC", "Manufacturer", "Ports", "Device Type", "Latency", "Banner"), show="headings")
        self.tree.heading("IP", text="IP Address")
        self.tree.heading("Hostname", text="Hostname")
        self.tree.heading("Manufacturer", text="Manufacturer")
        self.tree.heading("MAC", text="MAC Address")
        self.tree.heading("Ports", text="Open Ports")
        self.tree.heading("Device Type", text="Device Type")
        self.tree.heading("Latency", text="Latency (ms)")
        self.tree.heading("Banner", text="Banner")
        self.tree.tag_configure("mdns", background="#f0f8ff", font=("TkDefaultFont", 9, "italic"))
        self.tree.tag_configure("default", font=("TkDefaultFont", 9))
        self.tree.pack(fill="both", expand=True, padx=10, pady=5)
        
        # --- COLUMN WIDTHS & ALIGNMENT ---
        self.tree.column("IP", width=120, anchor="w")
        self.tree.column("Hostname", width=140, anchor="w")
        self.tree.column("MAC", width=160, minwidth=140, stretch=False, anchor="w")
        self.tree.column("Manufacturer", width=160, anchor="w")
        self.tree.column("Ports", width=100, anchor="w")
        self.tree.column("Device Type", width=120, anchor="w")
        self.tree.column("Latency", width=80, anchor="e")  # Right-aligned numbers
        self.tree.column("Banner", width=180, anchor="w", stretch=True)

    def update_status(self, message: str):
        try:
            self.status_var.set(message)
            self.root.update_idletasks()
        except Exception as e:
            logger.error(f"Error updating status: {e}")

    def _update_progress_ui(self, current: int, total: int, message: str):
        try:
            self.progress["maximum"] = total
            self.progress["value"] = current
            self.status_var.set(message)
        except Exception as e:
            logger.error(f"Error updating progress UI: {e}")

    def update_progress(self, current: int, total: int, message: str):
        try:
            self.root.after(0, self._update_progress_ui, current, total, message)
        except Exception as e:
            logger.error(f"Error updating progress: {e}")

    def insert_to_treeview(self, ip: str, 
                          hostname: Optional[str] = None, 
                          latency_ms: Optional[float] = None, 
                          mac: Optional[str] = None,
                          manufacturer: Optional[str] = None):
        # 🔥 Add this debug line
        logger.debug(f"mPidinsert_callback: ip={ip}, host={hostname}, mac={mac}, vendor={manufacturer}")

        try:
            self.root.after(0, self._insert_to_treeview_ui, ip, hostname, latency_ms, mac, manufacturer)
        except Exception as e:
            logger.error(f"Insert to treeview error: {e}")

    def _insert_to_treeview_ui(self, ip: str, 
                              hostname: Optional[str], 
                              latency_ms: Optional[float], 
                              mac: Optional[str], 
                              manufacturer: Optional[str]):
        logger.debug(f"Inserting/updating host: IP={ip}, Hostname={hostname}, MAC={mac}, Manufacturer={manufacturer}, is_mdns={'mDNS' in str(manufacturer) or '(mDNS)' in str(hostname)}")
        try:
            # Safe defaults
            hostname = hostname or "Unknown"
            mac = mac or "N/A"
            manufacturer = manufacturer or "Unknown Vendor"
            latency_str = f"{latency_ms:.2f}" if latency_ms else "N/A"

            values = (ip, hostname, mac, manufacturer, "", "Alive Host", 
                      f"{latency_ms:.2f}" if latency_ms else "N/A", "Scanning...")            

            # --- Duplicate Handling with mDNS Priority ---
            duplicate_item = None
            for item in self.tree.get_children():
                if self.tree.item(item)["values"][0] == ip:
                    duplicate_item = item
                    break

            if duplicate_item:
                old_values = self.tree.item(duplicate_item)["values"]
                old_ip, old_hostname, old_mac, old_manufacturer, old_ports, old_device_type, old_latency, old_banner = old_values

                new_values = list(old_values)
                updated = False

                # ✅ Priority 1: Prefer mDNS hostname and manufacturer
                is_new_mdns = "mDNS" in str(manufacturer)
                is_old_mdns = "(mDNS)" in str(old_hostname) or "mDNS" in str(old_manufacturer)

                if is_new_mdns and not is_old_mdns:
                    new_values[1] = hostname or old_hostname
                    new_values[3] = manufacturer or old_manufacturer
                    updated = True

                # ✅ Priority 2: Update MAC if missing
                if (old_mac in ["N/A", ""]) and mac not in ["N/A", ""]:
                    new_values[2] = mac
                    # Optionally update manufacturer if MAC is new
                    if not is_new_mdns:  # Don't override mDNS vendor
                        new_manufacturer = mac_vendor_lookup(mac)
                        if new_manufacturer:
                            new_values[3] = new_manufacturer
                    updated = True

                # ✅ Only update if something changed
                if updated:
                    self.tree.item(duplicate_item, values=new_values)
                    logger.info(f"mPidupdated info for {ip}: {new_values}")

            # ✅ Only after all duplicate logic — insert new row if no duplicate
            else:
                is_mdns = "(mDNS)" in str(hostname) or "mDNS" in str(manufacturer)
                tag = "mdns" if is_mdns else "default"
                self.tree.insert("", "end", values=values, tags=(tag,))

        except Exception as e:
            logger.error(f"Treeview UI update error: {e}")
            logger.debug(f"mPidSetting MAC: host={ip}, mac={mac}, hostname={hostname}, manufacturer={manufacturer}")

    def cancel_current_scan(self):
        try:
            logger.info("Cancel button pressed")
            self.cancel_scan = True

            if self.scanner and hasattr(self.scanner, '_cancel_event'):
                self.scanner._cancel_event.set()
                logger.info("Cancellation event set")

            self.scan_button["state"] = "normal"
            self.analyze_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"
            self.update_status("Scan cancelled")
        except Exception as e:
            logger.error(f"Error during cancellation: {e}", exc_info=True)
            self.scan_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"
            self.update_status("Cancellation failed")

    def run_scan(self):
        try:
            # 🔥 Enable debug logging if checkbox is on
            if self.debug_mode.get():
                logging.getLogger().setLevel(logging.DEBUG)
                logger.debug("sPidDebug logging enabled")
            else:
                logging.getLogger().setLevel(logging.INFO)
            logger.info("=== Starting scan ===")
            self.update_status("Initializing scan...")
            self.root.update()

            network = ipaddress.ip_network(self.network_entry.get(), strict=False)
            targets = [str(ip) for ip in network.hosts()] or [self.network_entry.get()]
            ports = [int(p) for p in self.ports_entry.get().split(",") if p.strip().isdigit()]

            logger.info(f"Scanning {len(targets)} targets with {len(ports)} ports")

            if len(ports) > 20:
                ports = ports[:20]
                self.ports_entry.delete(0, tk.END)
                self.ports_entry.insert(0, ",".join(map(str, ports)))
                messagebox.showwarning("Port Limit", "Too many ports specified. Limiting to 20.")

            self.scanner = NetworkScanner(targets, ports)
            self.scanner.gui_update_callback = self.update_host_mac  # Set the callback

            self.cancel_scan = False
            self.scan_button["state"] = "disabled"
            self.analyze_button["state"] = "disabled"
            self.topology_button["state"] = "disabled"
            self.cancel_button["state"] = "normal"
            

            # Start scan in a separate thread
            thread = threading.Thread(target=self._scan_thread, daemon=True)
            thread.start()

        except Exception as e:
            logger.error(f"Scan failed: {e}", exc_info=True)
            messagebox.showerror("Scan Error", f"Scan failed: {e}")
            self.update_status(f"Scan failed: {e}")
            self.scan_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"

    def _scan_thread(self):
        try:
            self.update_status("Scanning network...")
            logger.info("Starting scan_network method")
            self.root.after(0, lambda: self.tree.delete(*self.tree.get_children()))

            self.alive_hosts = self.scanner.scan_network(
                progress_callback=self.update_progress,
                insert_callback=self.insert_to_treeview,
                scan_type=self.scan_type.get(),
                use_mdns=self.use_mdns.get()
            )

            logger.info(f"Scan completed: {len(self.alive_hosts)} hosts found")

            if not self.cancel_scan:
                self.root.after(0, self._scan_complete)
        except Exception as e:
            logger.error(f"Scan error: {e}", exc_info=True)
            if not self.cancel_scan:
                self.root.after(0, lambda: self._scan_failed(str(e)))
                
    def update_host_mac(self, host: str, mac: str):
        """Update the MAC address for a host in the treeview - to be called from scanner"""
        try:
            self.root.after(0, self._update_host_mac, host, mac)
        except Exception as e:
            logger.error(f"Error scheduling MAC update: {e}")

    def _update_host_mac(self, host: str, mac: str):
        """Update the MAC address for a host in the treeview - runs on main thread"""
        try:
            for item in self.tree.get_children():
                values = self.tree.item(item)["values"]
                if values[0] == host:  # IP matches
                    new_values = list(values)
                    new_values[2] = mac  # Update MAC column
                    self.tree.item(item, values=new_values)
                    break
        except Exception as e:
            logger.error(f"Error updating MAC in treeview: {e}")

    def _scan_complete(self):
        try:
            self.update_status(f"Scan complete. Found {len(self.alive_hosts)} hosts.")
            self.scan_button["state"] = "normal"
            self.analyze_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"
            self.topology_button["state"] = "disabled"
        except Exception as e:
            logger.error(f"Error in _scan_complete: {e}")

    def _scan_failed(self, error_msg: str):
        try:
            messagebox.showerror("Scan Error", f"Scan failed: {error_msg}")
            self.update_status(f"Scan failed: {error_msg}")
            self.scan_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"
        except Exception as e:
            logger.error(f"Error in _scan_failed: {e}")

    # And modify the analyze_hosts method to use it
    def analyze_hosts(self):
        if not self.alive_hosts:
            messagebox.showwarning("No Hosts", "No hosts to analyze. Run a scan first.")
            return
        try:
            logger.info("=== Starting analysis ===")
            self.cancel_scan = False
            if self.debug_mode.get():
                # Save current scan results for comparison
                with open("before_analysis.csv", "w", encoding="utf-8-sig") as f:  # ← Add encoding
                    f.write("IP,MAC,Hostname,DeviceType\n")
                    for item in self.tree.get_children():
                        values = self.tree.item(item)["values"]
                        # Escape or remove emoji if needed, or just encode safely
                        f.write(f"{values[0]},{values[2]},{values[1]},{values[4]}\n")

            # Start the analysis in a separate thread
            self.update_status("Analyzing hosts...Please wait...This will take a long time on large Networks")
            thread = threading.Thread(target=self._analyze_thread, daemon=True)
            thread.start()
            
            #if "(mDNS)" in existing_hostname:
            #    hostname = existing_hostname
            #else:
            #    hostname = new_hostname or f"host-{ip.split('.')[-1]}"

        except Exception as e:
            logger.error(f"Analysis failed: {e}", exc_info=True)
            messagebox.showerror("Analysis Error", f"Analysis failed: {e}")
            self.update_status(f"Analysis failed: {e}")

            if self.debug_mode.get():
                # Save results after analysis
                with open("after_analysis.csv", "w") as f:
                    f.write("IP,MAC,Hostname,DeviceType\n")
                    for result in self.scanner.scan_results:
                        f.write(f"{result['ip']},{result['mac']},{result['hostname']},{result['device_type']}\n")

    def _analyze_thread(self):
        try:
            results = self.scanner.analyze_hosts(self.alive_hosts, progress_callback=self.update_progress)

            if not self.cancel_scan:
                self.root.after(0, self._analysis_complete, results)
        except Exception as e:
            logger.error(f"Analysis error: {e}", exc_info=True)
            if not self.cancel_scan:
                self.root.after(0, lambda: self._analysis_failed(str(e)))

    def _analysis_complete(self, results: List):
        try:
            # Store current mDNS hostnames BEFORE clearing the tree
            current_mdns_names = {}
            for item in self.tree.get_children():
                values = self.tree.item(item)["values"]
                ip = values[0]
                hostname = values[1]
                if "(mDNS)" in str(hostname):
                    current_mdns_names[ip] = hostname  # Remember mDNS name

            # Now clear and rebuild
            self.tree.delete(*self.tree.get_children())

            for result in results:
                ip = result["ip"]

                # ✅ Use mDNS name if we had one
                if ip in current_mdns_names:
                    hostname = current_mdns_names[ip]
                else:
                    # Otherwise use new name or fallback
                    hostname = result["hostname"] or f"host-{ip.split('.')[-1]}"

                mac = result["mac"] or "N/A"
                manufacturer = result["manufacturer"] or "Unknown Vendor"
                open_ports = ", ".join(map(str, result["open_ports"])) if result["open_ports"] else ""
                device_type = result["device_type"] or "Unknown"
                latency_ms = result["latency_ms"]
                latency_str = f"{latency_ms:.2f}" if latency_ms else "N/A"
                banner = result["banner"] or ""

                # Ensure manufacturer fallback
                if not manufacturer or manufacturer in ["N/A", "Unknown Vendor"]:
                    manufacturer = "Unknown Vendor"

                # Re-apply mDNS tag/emoji if needed
                is_mdns = "(mDNS)" in hostname
                if is_mdns and not hostname.startswith("📍"):
                    hostname = f"📍 {hostname}"

                tag = ("mdns",) if is_mdns else ("default",)

                self.tree.insert("", "end", values=(
                    ip, hostname, mac, manufacturer,
                    open_ports, device_type, latency_str, banner
                ), tags=tag)

            self.update_status(f"Analysis complete. Processed {len(results)} hosts.")
            self.scan_button["state"] = "normal"
            self.analyze_button["state"] = "normal"
            self.topology_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"

        except Exception as e:
            logger.error(f"Error in _analysis_complete: {e}")
            self.update_status(f"Analysis display failed: {str(e)}")
            self.scan_button["state"] = "normal"
            self.analyze_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"
            
    def _analysis_failed(self, error_msg: str):
        try:
            messagebox.showerror("Analysis Error", f"Analysis failed: {error_msg}")
            self.update_status(f"Analysis failed: {error_msg}")
            self.scan_button["state"] = "normal"
            self.analyze_button["state"] = "normal"
            self.cancel_button["state"] = "disabled"
        except Exception as e:
            logger.error(f"Error in _analysis_failed: {e}")

    def show_topology(self):
        if not self.scanner or not self.scanner.scan_results:
            messagebox.showwarning("No Data", "No scan results to display. Run a scan and analyze first.")
            return
        try:
            logger.debug("Starting show_topology")
            launch_topology_map(self.root, self.scanner.scan_results, None, True)
        except Exception as e:
            logger.error(f"Topology display failed: {e}", exc_info=True)
            messagebox.showerror("Topology Error", f"Topology display failed: {e}")

if __name__ == "__main__":
    root = tk.Tk()
    root.geometry("1200x600")
    app = NetworkScannerApp(root)
    root.mainloop()