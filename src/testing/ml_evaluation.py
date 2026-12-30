
import os
import sys
import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest

BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../..")
)

sys.path.insert(0, BASE_DIR)

from src.database.db import init_db, save_alert

TEST_FILE = os.path.join(BASE_DIR, "data/test_evaluation.csv")
MODEL_FILE = os.path.join(BASE_DIR, "models/isolation_forest_improved.joblib")

# Generate a controlled normal-traffic training baseline
np.random.seed(42)

training_data = pd.DataFrame({
    "packet_count": np.random.randint(1, 7, 300),
    "unique_ports": np.random.randint(1, 4, 300),
    "average_size": np.random.randint(100, 1001, 300),
    "maximum_size": np.random.randint(200, 1401, 300)
})

# Train Isolation Forest
model = IsolationForest(
    n_estimators=150,
    contamination=0.05,
    random_state=42
)

model.fit(training_data)

# Load test traffic
df = pd.read_csv(TEST_FILE)

# Aggregate traffic by source IP
features = df.groupby("Source IP").agg(
    packet_count=("Packet Size", "count"),
    unique_ports=("Destination Port", "nunique"),
    average_size=("Packet Size", "mean"),
    maximum_size=("Packet Size", "max")
).reset_index()

X_test = features[
    [
        "packet_count",
        "unique_ports",
        "average_size",
        "maximum_size"
    ]
]

# Predict anomalies
features["Prediction"] = model.predict(X_test)

# Initialize database
init_db()

saved_alerts = 0

print("\nIMPROVED ISOLATION FOREST RESULTS")
print("--------------------------------")

for _, row in features.iterrows():

    if row["Prediction"] == -1:
        status = "POTENTIAL ANOMALY"

        # Save ML anomaly into SQLite
        alert = {
            "type": "ML Traffic Anomaly",
            "source": str(row["Source IP"]),
            "destination": "Multiple destinations",
            "details": (
                f"Packets: {row['packet_count']}, "
                f"Unique ports: {row['unique_ports']}, "
                f"Average size: {row['average_size']:.2f}, "
                f"Maximum size: {row['maximum_size']}"
            ),
            "severity": "Informational",
             "source_type": "Test"
        }

        if save_alert(alert):
            saved_alerts += 1

    else:
        status = "NORMAL"

    print(
        row["Source IP"],
        "| Packets:", row["packet_count"],
        "| Unique ports:", row["unique_ports"],
        "| Maximum size:", row["maximum_size"],
        "|", status
    )

normal = (features["Prediction"] == 1).sum()
anomalies = (features["Prediction"] == -1).sum()

# Save trained model
joblib.dump(model, MODEL_FILE)

print("\nML EVALUATION SUMMARY")
print("---------------------")
print("Sources tested:", len(features))
print("Normal sources:", normal)
print("Potential anomalies:", anomalies)
print("New alerts saved to database:", saved_alerts)
print("Model saved:", MODEL_FILE)
