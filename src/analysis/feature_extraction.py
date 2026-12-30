
from scapy.all import rdpcap, IP, TCP, UDP
import csv
import os

# Input PCAP file
pcap_file = "data/test.pcap"

# Output CSV file
csv_file = "data/network_traffic.csv"

# Check whether PCAP file exists
if not os.path.exists(pcap_file):
    print("Error: PCAP file not found!")
    exit()

# Read captured packets
packets = rdpcap(pcap_file)

packet_count = 0

# Extract packet features
with open(csv_file, "w", newline="") as file:

    writer = csv.writer(file)

    # CSV column headings
    writer.writerow([
        "Timestamp",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "Packet Size"
    ])

    for packet in packets:

        if IP in packet:

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

            protocol = "OTHER"
            source_port = 0
            destination_port = 0

            if TCP in packet:
                protocol = "TCP"
                source_port = packet[TCP].sport
                destination_port = packet[TCP].dport

            elif UDP in packet:
                protocol = "UDP"
                source_port = packet[UDP].sport
                destination_port = packet[UDP].dport

            timestamp = float(packet.time)
            packet_size = len(packet)

            writer.writerow([
                timestamp,
                source_ip,
                destination_ip,
                protocol,
                source_port,
                destination_port,
                packet_size
            ])

            packet_count += 1

print("\nPacket Feature Extraction Completed!")
print("Total IP packets:", packet_count)
print("CSV file generated:", csv_file)
