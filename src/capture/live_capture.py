from scapy.all import sniff, IP, TCP, UDP
import csv
import os
import signal
from datetime import datetime

# Project paths
BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../..")
)

INTERFACE = "eth0"
CSV_FILE = os.path.join(BASE_DIR, "data", "live_traffic.csv")

os.makedirs(os.path.dirname(CSV_FILE), exist_ok=True)

# Capture control
stop_requested = False
packet_count = 0


def stop_capture(signum, frame):
    global stop_requested
    stop_requested = True
    print("\nStopping packet capture...")


def process_packet(packet, writer, csv_file):
    global packet_count

    if IP not in packet:
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    protocol = "OTHER"
    source_port = ""
    destination_port = ""

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif packet[IP].proto == 1:
        protocol = "ICMP"

    packet_size = len(packet)

    timestamp = datetime.fromtimestamp(
        float(packet.time)
    ).strftime("%Y-%m-%d %H:%M:%S")

    packet_count += 1

    writer.writerow([
        timestamp,
        source_ip,
        destination_ip,
        protocol,
        source_port,
        destination_port,
        packet_size
    ])

    csv_file.flush()

    print(
        f"Packet {packet_count}: "
        f"{source_ip} -> {destination_ip} | "
        f"{protocol} | {packet_size} bytes",
        flush=True
    )


def start_capture():

    global packet_count, stop_requested

    packet_count = 0
    stop_requested = False

    signal.signal(signal.SIGTERM, stop_capture)

    file_exists = (
        os.path.exists(CSV_FILE)
        and os.path.getsize(CSV_FILE) > 0
    )

    print("NETWORK INTRUSION DETECTION SYSTEM")
    print("----------------------------------")
    print("Interface:", INTERFACE)
    print("Starting live packet capture...")
    print("Press CTRL+C to stop.\n")

    try:
        with open(
            CSV_FILE,
            "a",
            newline="",
            encoding="utf-8"
        ) as csv_file:

            writer = csv.writer(csv_file)

            if not file_exists:
                writer.writerow([
                    "Timestamp",
                    "Source IP",
                    "Destination IP",
                    "Protocol",
                    "Source Port",
                    "Destination Port",
                    "Packet Size"
                ])
                csv_file.flush()

            while not stop_requested:

                sniff(
                    iface=INTERFACE,
                    prn=lambda packet: process_packet(
                        packet, writer, csv_file
                    ),
                    store=False,
                    timeout=1
                )

    except KeyboardInterrupt:
        print("\nCapture interrupted.")

    except Exception as error:
        print("\nCapture error:", error)

    finally:
        print("\nTotal packets captured:", packet_count)
        print("Traffic saved to:", CSV_FILE)
        print("Packet capture stopped.")


if __name__ == "__main__":
    start_capture()
