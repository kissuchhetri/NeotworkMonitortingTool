from scapy.all import sniff, ARP, IP, TCP, get_if_list
import socket
import threading
import queue
import tkinter as tk
from tkinter import scrolledtext, messagebox, filedialog
import ipaddress
import time
import sys

# ==================================================
# Global State
# ==================================================
log_queue = queue.Queue()
stop_event = threading.Event()

arp_count = 0
tcp_count = 0

sniffer_threads = []

DEFAULT_PORTS = "21,22,23,25,53,80,443,8080"

# ==================================================
# Utility Functions
# ==================================================
def safe_log(message):
    timestamp = time.strftime("%H:%M:%S")
    log_queue.put(f"[{timestamp}] {message}")

def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

# ==================================================
# Packet Handlers
# ==================================================
def arp_monitor(packet):
    global arp_count
    if packet.haslayer(ARP):
        arp_count += 1
        update_stats()
        safe_log(
            f"[ARP] IP: {packet[ARP].psrc} | MAC: {packet[ARP].hwsrc}"
        )

def tcp_monitor(packet):
    global tcp_count
    if packet.haslayer(TCP) and packet.haslayer(IP):
        tcp_count += 1
        update_stats()
        safe_log(
            f"[TCP] {packet[IP].src}:{packet[TCP].sport} → "
            f"{packet[IP].dst}:{packet[TCP].dport}"
        )

def sniff_worker(filter_expr, handler, iface):
    sniff(
        filter=filter_expr,
        iface=iface,
        prn=handler,
        store=False,
        stop_filter=lambda _: stop_event.is_set()
    )

# ==================================================
# Sniffing Controls
# ==================================================
def start_arp():
    start_sniffer("arp", arp_monitor)
    safe_log("ARP monitoring started")

def start_tcp():
    start_sniffer("tcp", tcp_monitor)
    safe_log("TCP monitoring started")

def start_sniffer(filter_expr, handler):
    stop_event.clear()
    iface = iface_var.get()

    t = threading.Thread(
        target=sniff_worker,
        args=(filter_expr, handler, iface),
        daemon=True
    )
    sniffer_threads.append(t)
    t.start()

def stop_sniffing():
    stop_event.set()
    safe_log("Sniffing stopped")

# ==================================================
# Port Scanner
# ==================================================
def port_scan():
    target = ip_entry.get().strip()
    port_text = ports_entry.get().strip()

    if not validate_ip(target):
        messagebox.showerror("Error", "Invalid IP address")
        return

    try:
        ports = [int(p) for p in port_text.split(",")]
    except ValueError:
        messagebox.showerror("Error", "Invalid port list")
        return

    safe_log(f"[SCAN] Scanning {target}")

    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                if sock.connect_ex((target, port)) == 0:
                    safe_log(f"[OPEN] Port {port}")
        except Exception as e:
            safe_log(f"[ERROR] Port {port}: {e}")

    safe_log("[SCAN] Completed")

# ==================================================
# Logging & Stats
# ==================================================
def process_log_queue():
    while not log_queue.empty():
        msg = log_queue.get()
        output_box.insert(tk.END, msg + "\n")
        output_box.yview(tk.END)
    root.after(100, process_log_queue)

def update_stats():
    arp_label.config(text=f"ARP: {arp_count}")
    tcp_label.config(text=f"TCP: {tcp_count}")

def clear_logs():
    output_box.delete("1.0", tk.END)
    safe_log("Logs cleared")

def save_logs():
    file = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt")]
    )
    if file:
        with open(file, "w") as f:
            f.write(output_box.get("1.0", tk.END))
        safe_log(f"Logs saved to {file}")

# ==================================================
# GUI Setup
# ==================================================
root = tk.Tk()
root.title("Advanced Network Monitoring Tool")
root.geometry("1000x600")

# ------------------
# Top Controls
# ------------------
top_frame = tk.Frame(root)
top_frame.pack(pady=5)

tk.Button(top_frame, text="Start ARP", command=start_arp, width=12).grid(row=0, column=0, padx=4)
tk.Button(top_frame, text="Start TCP", command=start_tcp, width=12).grid(row=0, column=1, padx=4)
tk.Button(top_frame, text="Stop", command=stop_sniffing, width=12).grid(row=0, column=2, padx=4)
tk.Button(top_frame, text="Clear Logs", command=clear_logs, width=12).grid(row=0, column=3, padx=4)
tk.Button(top_frame, text="Save Logs", command=save_logs, width=12).grid(row=0, column=4, padx=4)

# ------------------
# Interface Selection
# ------------------
iface_frame = tk.Frame(root)
iface_frame.pack(pady=5)

tk.Label(iface_frame, text="Interface:").grid(row=0, column=0)
iface_var = tk.StringVar(value=get_if_list()[0])
iface_menu = tk.OptionMenu(iface_frame, iface_var, *get_if_list())
iface_menu.grid(row=0, column=1, padx=5)

# ------------------
# Port Scan Controls
# ------------------
scan_frame = tk.Frame(root)
scan_frame.pack(pady=5)

tk.Label(scan_frame, text="Target IP:").grid(row=0, column=0)
ip_entry = tk.Entry(scan_frame, width=18)
ip_entry.grid(row=0, column=1, padx=5)

tk.Label(scan_frame, text="Ports:").grid(row=0, column=2)
ports_entry = tk.Entry(scan_frame, width=30)
ports_entry.insert(0, DEFAULT_PORTS)
ports_entry.grid(row=0, column=3, padx=5)

tk.Button(scan_frame, text="Scan", command=port_scan).grid(row=0, column=4, padx=5)

# ------------------
# Output Box
# ------------------
output_box = scrolledtext.ScrolledText(root, width=120, height=25)
output_box.pack(pady=10)

# ------------------
# Status Bar
# ------------------
status_frame = tk.Frame(root)
status_frame.pack(fill=tk.X)

arp_label = tk.Label(status_frame, text="ARP: 0", anchor="w")
arp_label.pack(side=tk.LEFT, padx=10)

tcp_label = tk.Label(status_frame, text="TCP: 0", anchor="w")
tcp_label.pack(side=tk.LEFT, padx=10)

# ==================================================
# Startup & Shutdown
# ==================================================
safe_log("Network Monitoring Tool Started")
root.after(100, process_log_queue)

def on_close():
    stop_event.set()
    root.destroy()
    sys.exit(0)

root.protocol("WM_DELETE_WINDOW", on_close)
root.mainloop()
