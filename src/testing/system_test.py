
import os
import csv
import joblib
import pandas as pd
from collections import defaultdict

BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../..")
)

DATA_FILE = os.path.join(BASE_DIR, "data/test_evaluation.csv")
MODEL_FILE = os.path.join(BASE_DIR, "models/isolation_forest.joblib")

# Create controlled test traffic
rows = []

# Normal traffic
for i in range(5):
    rows.append([
        1000 + i,
        "192.168.1.10",
        "192.168.1.20",
        "TCP",
        5000 + i,
        443,
        500 + i * 10
    ])

# Possible port scan: same source, five destination ports
for i, port in enumerate([21, 22, 23, 80, 443]):
    rows.append([
        2000 + i,
        "192.168.1.50",
        "192.168.1.20",
        "TCP",
        6000 + i,
        port,
        60
    ])

# Repeated connections: same source and destination
for i in range(10):
    rows.append([
        3000 + i,
        "192.168.1.60",
        "192.168.1.30",
        "TCP",
        7000 + i,
        8080,
        100
    ])

# Large packet observation
rows.append([
    4000,
    "192.168.1.70",
    "192.168.1.40",
    "TCP",
    8000,
    443,
    1800
])

columns = [
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Size"
]

os.makedirs(os.path.dirname(DATA_FILE), exist_ok=True)

with open(DATA_FILE, "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(columns)
    writer.writerows(rows)

print("Test dataset created:", DATA_FILE)

# Load test dataset
df = pd.read_csv(DATA_FILE)

# Rule-based testing
connections = defaultdict(int)
destination_ports = defaultdict(set)

for _, row in df.iterrows():
    source = row["Source IP"]
    destination = row["Destination IP"]

    connections[(source, destination)] += 1
    destination_ports[source].add(int(row["Destination Port"]))

print("\nRULE-BASED TEST RESULTS")
print("-----------------------")

for source, ports in destination_ports.items():
    if len(ports) >= 5:
        print("Possible Port Scan:", source,
              "- Accessed", len(ports), "ports")

for (source, destination), count in connections.items():
    if count >= 10:
        print("Repeated Connections:", source,
              "to", destination, "-", count, "records")

large_packets = df[df["Packet Size"] > 1400]

print("Large packet observations:", len(large_packets))

# Machine learning testing
print("\nMACHINE LEARNING TEST RESULTS")
print("-----------------------------")

if not os.path.exists(MODEL_FILE):
    print("Trained ML model not found.")
else:
    model = joblib.load(MODEL_FILE)

    df["Protocol_Code"] = df["Protocol"].map({
        "TCP": 6,
        "UDP": 17,
        "ICMP": 1,
        "OTHER": 0
    }).fillna(0)

    features = df[
        [
            "Packet Size",
            "Source Port",
            "Destination Port",
            "Protocol_Code"
        ]
    ]

    predictions = model.predict(features)

    normal = sum(predictions == 1)
    anomalies = sum(predictions == -1)

    print("Total test records:", len(df))
    print("Predicted normal:", normal)
    print("Predicted anomalies:", anomalies)

print("\nSYSTEM TEST COMPLETED")
