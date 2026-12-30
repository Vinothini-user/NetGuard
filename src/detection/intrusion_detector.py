import csv
import os
import sys
from collections import defaultdict

# Locate project directory
BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../..")
)

sys.path.insert(0, BASE_DIR)

from src.database.db import init_db, save_alert

CSV_FILE = os.environ.get(
    "NIDS_CSV_FILE",
    os.path.join(BASE_DIR, "data/live_traffic.csv")
)

PORT_SCAN_THRESHOLD = 5
REPEATED_CONNECTION_THRESHOLD = 10
LARGE_PACKET_THRESHOLD = 1400

connections = defaultdict(int)
destination_ports = defaultdict(set)
large_packets = defaultdict(list)

alerts = []

# Initialize database
init_db()

# Read live traffic CSV
if not os.path.exists(CSV_FILE):
    print("Live traffic CSV not found:", CSV_FILE)
    sys.exit(1)

with open(CSV_FILE, "r", newline="", encoding="utf-8-sig") as file:

    reader = csv.DictReader(file)

    for row in reader:

        source_ip = row["Source IP"].strip()
        destination_ip = row["Destination IP"].strip()

        protocol = row["Protocol"].strip()

        source_port = row["Source Port"].strip()
        destination_port = row["Destination Port"].strip()

        packet_size = int(row["Packet Size"])

        # Count packets between IP addresses
        connections[(source_ip, destination_ip)] += 1

        # Collect valid destination ports
        if destination_port:
            destination_ports[source_ip].add(
                int(destination_port)
            )

        # Record large packet observations
        if packet_size > LARGE_PACKET_THRESHOLD:
            large_packets[
                (source_ip, destination_ip)
            ].append(packet_size)


# Rule 1: Possible port scan
for source_ip, ports in destination_ports.items():

    if len(ports) >= PORT_SCAN_THRESHOLD:

        alerts.append({
            "type": "Possible Port Scan",
            "source": source_ip,
            "destination": "Multiple ports",
            "details": f"Accessed {len(ports)} destination ports",
            "severity": "Medium",
            "source_type": "Live"
        })


# Rule 2: Repeated packet activity
for (source_ip, destination_ip), count in connections.items():

    if count >= REPEATED_CONNECTION_THRESHOLD:

        alerts.append({
            "type": "Repeated Connections",
            "source": source_ip,
            "destination": destination_ip,
            "details": f"Observed {count} packets",
            "severity": "Medium",
            "source_type": "Live"
        })


# Rule 3: Large packet observation
for (source_ip, destination_ip), sizes in large_packets.items():

    alerts.append({
        "type": "Large Packet Observation",
        "source": source_ip,
        "destination": destination_ip,
        "details": (
            f"Observed {len(sizes)} packets above "
            f"{LARGE_PACKET_THRESHOLD} bytes. "
            f"Maximum size: {max(sizes)} bytes"
        ),
        "severity": "Informational",
         "source_type": "Live"
    })


# Display and save alerts
print("\nLIVE NETWORK INTRUSION DETECTION REPORT")
print("---------------------------------------")

for alert in alerts:

    print("\nAlert:", alert["type"])
    print("Source IP:", alert["source"])
    print("Destination:", alert["destination"])
    print("Details:", alert["details"])
    print("Severity:", alert["severity"])

    saved = save_alert(alert)

    if saved:
        print("Database Status: Alert saved")
    else:
        print("Database Status: Duplicate alert skipped")


if not alerts:
    print("No suspicious activity detected.")

print("\nTotal detected events:", len(alerts))
