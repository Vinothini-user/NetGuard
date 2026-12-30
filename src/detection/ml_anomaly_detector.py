
import os
import sys
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest

# Project directory
BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../..")
)

sys.path.insert(0, BASE_DIR)

from src.database.db import init_db, save_alert

CSV_FILE = os.environ.get(
    "NIDS_CSV_FILE",
    os.path.join(BASE_DIR, "data/live_traffic.csv")
)
MODEL_FILE = os.path.join(BASE_DIR, "models/isolation_forest.joblib")

# Load live traffic dataset
if not os.path.exists(CSV_FILE):
    print("Live traffic CSV not found.")
    sys.exit(1)

df = pd.read_csv(CSV_FILE)

if len(df) < 10:
    print("Collect at least 10 packets before running ML detection.")
    sys.exit(1)

# Convert traffic information into numerical features
df["Protocol_Code"] = df["Protocol"].map({
    "TCP": 6,
    "UDP": 17,
    "ICMP": 1,
    "OTHER": 0
}).fillna(0)

feature_columns = [
    "Packet Size",
    "Source Port",
    "Destination Port",
    "Protocol_Code"
]

for column in feature_columns:
    df[column] = pd.to_numeric(
        df[column], errors="coerce"
    ).fillna(0)

X = df[feature_columns]

# Create and train Isolation Forest
model = IsolationForest(
    n_estimators=100,
    contamination=0.1,
    random_state=42
)

model.fit(X)

# Predict normal (1) or anomaly (-1)
df["Prediction"] = model.predict(X)
df["Anomaly Score"] = model.decision_function(X)

# Save trained model
os.makedirs(os.path.dirname(MODEL_FILE), exist_ok=True)
joblib.dump(model, MODEL_FILE)

# Initialize alert database
init_db()

print("\nMACHINE LEARNING ANOMALY DETECTION")
print("----------------------------------")

normal_count = 0
anomaly_count = 0

for _, row in df.iterrows():

    if row["Prediction"] == -1:

        anomaly_count += 1

        print("\nPotential Anomaly Detected")
        print("Source IP:", row["Source IP"])
        print("Destination IP:", row["Destination IP"])
        print("Protocol:", row["Protocol"])
        print("Packet Size:", row["Packet Size"])
        print("Anomaly Score:", round(row["Anomaly Score"], 4))

        alert = {
            "type": "ML Traffic Anomaly",
            "source": row["Source IP"],
            "destination": row["Destination IP"],
            "details": (
                f"Unusual traffic pattern. "
                f"Protocol: {row['Protocol']}, "
                f"Packet size: {row['Packet Size']} bytes"
            ),
            "severity": "Informational",
            "source_type": "Live"
        }

        saved = save_alert(alert)

        if saved:
            print("Database Status: Alert saved")
        else:
            print("Database Status: Duplicate alert skipped")

    else:
        normal_count += 1


print("\nML DETECTION SUMMARY")
print("--------------------")
print("Total traffic records:", len(df))
print("Normal records:", normal_count)
print("Potential anomalies:", anomaly_count)
print("Model saved to:", MODEL_FILE)
