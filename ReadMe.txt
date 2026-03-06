Advanced Network Monitoring Tool
A multi-functional network analysis application developed in Python. This tool provides a graphical interface for real-time packet interception and network reconnaissance, utilizing the Scapy library for deep packet inspection and Tkinter for an asynchronous user interface.

🚀 Features
ARP Monitoring: Tracks Address Resolution Protocol traffic to identify device discovery and potential spoofing attempts.

TCP Traffic Analysis: Logs source/destination IPs and ports for active TCP connections.

Integrated Port Scanner: Scans a target IP for common open ports to identify active services.

Asynchronous Architecture: Uses multi-threading to ensure the GUI remains responsive during intensive network sniffing.

Session Management: Features to clear live logs or save the captured data to a .txt file for external analysis.

🏗️ Runtime Architecture
The tool is built on a Producer-Consumer model to handle the high-speed nature of network traffic without freezing the interface:

Main Thread (GUI): Runs the Tkinter event loop and a periodic poller (root.after) that checks for new data.

Worker Threads: Background threads handle the blocking sniff() and socket operations.

Thread-Safe Queue: Acts as a buffer between the background workers and the UI, ensuring data integrity.

Signal Control: Uses a threading.Event to gracefully stop all background processes.

🛠️ Installation & Usage
Prerequisites

Python 3.x

Scapy: pip install scapy

Npcap (Windows): Required for raw packet capturing. Install from npcap.com.

Running the Tool

Because the tool interacts with raw network sockets, it requires administrative/root privileges.

Windows:
Run your terminal (CMD or PowerShell) as Administrator and execute:

Bash
python monitor.py
Linux:

Bash
sudo python3 monitor.py
🛡️ Educational Disclaimer
This project was developed for academic and ethical security research purposes. Never use this tool on a network where you do not have explicit permission to monitor or scan traffic. Unauthorized network access is illegal.

📝 Documenting Your Work
If you are submitting this for a class or project:

Interface Selection: Ensure you select the correct Network Interface Card (NIC) from the dropdown menu before starting.

Safe Shutdown: Always use the "Stop" button before closing the application to ensure threads are terminated correctly.