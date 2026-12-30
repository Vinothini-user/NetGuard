
import csv
import os
import subprocess
import sys
import time
from pathlib import Path

# Project directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Traffic file and batch settings
CSV_FILE = BASE_DIR / "data" / "live_traffic.csv"
BATCH_FILE = BASE_DIR / "data" / "monitor_batch.csv"

BATCH_SIZE = 10
CHECK_INTERVAL = 2

HEADERS = [
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Size"
]


def analyse_batch(rows):
    """Save new packets and run rule-based detection."""

    if not rows:
        return

    # Create a temporary CSV containing only new packets
    with open(BATCH_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(HEADERS)
        writer.writerows(rows)

    print(f"\n[MONITOR] Analysing {len(rows)} new packets...")

    # Pass the temporary CSV path to the detector
    environment = os.environ.copy()
    environment["NIDS_CSV_FILE"] = str(BATCH_FILE)

    try:
        result = subprocess.run(
            [
                sys.executable,
                str(BASE_DIR / "src" / "detection" / "intrusion_detector.py")
            ],
            cwd=BASE_DIR,
            env=environment,
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode == 0:
            print("[MONITOR] Rule-based analysis completed.")
            if result.stdout:
                print(result.stdout)
        else:
            print("[ERROR] Detection failed:")
            print(result.stderr)

    except subprocess.TimeoutExpired:
        print("[ERROR] Detection took too long.")

    finally:
        if BATCH_FILE.exists():
            BATCH_FILE.unlink()


def monitor_traffic():
    """Read only newly appended traffic records."""

    print("======================================")
    print(" AUTOMATIC NETWORK TRAFFIC MONITOR")
    print("======================================")
    print(f"Traffic file: {CSV_FILE}")
    print(f"Batch size: {BATCH_SIZE}")
    print("Waiting for new packets...")
    print("Press Ctrl+C to stop.\n")

    processed_position = 0
    pending_rows = []

    # Wait until the capture file exists
    while not CSV_FILE.exists():
        print("[WAITING] Start live packet capture first...")
        time.sleep(CHECK_INTERVAL)

    # Start at the end so old traffic is not analysed again
    with open(CSV_FILE, "r", newline="", encoding="utf-8") as file:
        file.seek(0, os.SEEK_END)
        processed_position = file.tell()

        try:
            while True:
                with open(
                    CSV_FILE, "r", newline="", encoding="utf-8"
                ) as traffic_file:

                    traffic_file.seek(processed_position)
                    reader = csv.reader(traffic_file)

                    for row in reader:
                        if len(row) != len(HEADERS):
                            continue

                        if row[0] == "Timestamp":
                            continue

                        pending_rows.append(row)

                    processed_position = traffic_file.tell()

                if len(pending_rows) >= BATCH_SIZE:
                    analyse_batch(pending_rows)
                    pending_rows = []

                time.sleep(CHECK_INTERVAL)

        except KeyboardInterrupt:
            print("\n[MONITOR] Stopping automatic monitoring...")

            # Process remaining packets before exiting
            if pending_rows:
                analyse_batch(pending_rows)

            print("[MONITOR] Monitoring stopped.")


if __name__ == "__main__":
    monitor_traffic()
