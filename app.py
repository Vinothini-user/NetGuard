import subprocess
import sys
from datetime import datetime
from flask import Flask, render_template, jsonify
import sqlite3
import csv
import os

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "data", "network_ids.db")
CSV_FILE = os.path.join(BASE_DIR, "data", "live_traffic.csv")
CAPTURE_SCRIPT = os.path.join(
    BASE_DIR, "src", "capture", "live_capture.py"
)

CAPTURE_LOG = os.path.join(
    BASE_DIR, "logs", "dashboard_capture.log"
)

capture_process = None

def get_dashboard_data():

    # Connect to SQLite database
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row

    alerts = connection.execute(
        "SELECT * FROM alerts ORDER BY id DESC"
    ).fetchall()

    connection.close()

    # Separate live and test alerts
    live_alerts = [
        alert for alert in alerts
        if alert["alert_source"] == "Live"
    ]

    test_alerts = [
        alert for alert in alerts
        if alert["alert_source"] == "Test"
        or alert["alert_source"] == "Historical/Test"
    ]

    # Count unique source IPs in live alerts
    unique_ips = len(set(
        alert["source_ip"] for alert in live_alerts
    ))

    # Count live alert categories
    alert_types = {}

    for alert in live_alerts:
        alert_type = alert["alert_type"]

        alert_types[alert_type] = (
            alert_types.get(alert_type, 0) + 1
        )

    # Read captured network traffic
    total_packets = 0
    protocols = {}
    recent_traffic = []

    if os.path.exists(CSV_FILE):

        with open(
            CSV_FILE,
            newline="",
            encoding="utf-8-sig"
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:

                total_packets += 1

                protocol = row["Protocol"]

                protocols[protocol] = (
                    protocols.get(protocol, 0) + 1
                )

                recent_traffic.append(row)

    # Keep only the latest 20 packets
    recent_traffic = recent_traffic[-20:]

    # Return dashboard data
    return {
        "live_alerts": live_alerts,
        "test_alerts": test_alerts,
        "total_live_alerts": len(live_alerts),
        "total_test_alerts": len(test_alerts),
        "unique_ips": unique_ips,
        "alert_types": alert_types,
        "total_packets": total_packets,
        "protocols": protocols,
        "recent_traffic": recent_traffic
    }


# Main dashboard
@app.route("/")
def dashboard():

    data = get_dashboard_data()

    return render_template(
        "index.html",
        data=data
    )


# Dashboard API
@app.route("/api/dashboard")
def dashboard_api():

    data = get_dashboard_data()

    # Convert SQLite rows into JSON-compatible dictionaries
    data["live_alerts"] = [
        dict(alert) for alert in data["live_alerts"]
    ]

    data["test_alerts"] = [
        dict(alert) for alert in data["test_alerts"]
    ]

    return jsonify(data)

# Start live packet capture
@app.route("/api/capture/start", methods=["POST"])
def start_capture_api():

    global capture_process

    if capture_process is not None and capture_process.poll() is None:
        return jsonify({
            "status": "running",
            "message": "Packet capture is already running."
        })

    os.makedirs(os.path.dirname(CAPTURE_LOG), exist_ok=True)

    try:
        log_file = open(CAPTURE_LOG, "a", encoding="utf-8")

        capture_process = subprocess.Popen(
            [sys.executable, CAPTURE_SCRIPT],
            cwd=BASE_DIR,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True
        )

        log_file.close()

        return jsonify({
            "status": "started",
            "message": "Live packet capture started."
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# Stop live packet capture
@app.route("/api/capture/stop", methods=["POST"])
def stop_capture_api():

    global capture_process

    if capture_process is None or capture_process.poll() is not None:
        return jsonify({
            "status": "stopped",
            "message": "Packet capture is not running."
        })

    try:
        capture_process.terminate()
        capture_process.wait(timeout=5)

        return jsonify({
            "status": "stopped",
            "message": "Packet capture stopped successfully."
        })

    except subprocess.TimeoutExpired:
        capture_process.kill()
        capture_process.wait()

        return jsonify({
            "status": "stopped",
            "message": "Packet capture was force-stopped."
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# Get capture status
@app.route("/api/capture/status")
def capture_status_api():

    running = (
        capture_process is not None
        and capture_process.poll() is None
    )

    return jsonify({
        "running": running
    })

# Run Flask application
if __name__ == "__main__":

    app.run(
    host="127.0.0.1",
    port=5000,
    debug=False,
    use_reloader=False
    )
