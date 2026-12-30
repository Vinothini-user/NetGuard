
import sqlite3
from datetime import datetime, timedelta

DB_FILE = "data/network_ids.db"

def init_db():
    connection = sqlite3.connect(DB_FILE)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            alert_type TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            details TEXT,
            severity TEXT,
            alert_source TEXT DEFAULT 'Historical/Test'
        )
    """)

    # Add the column to an existing database if it is missing
    columns = [
        row[1] for row in
        connection.execute("PRAGMA table_info(alerts)").fetchall()
    ]

    if "alert_source" not in columns:
        connection.execute("""
            ALTER TABLE alerts
            ADD COLUMN alert_source TEXT DEFAULT 'Historical/Test'
        """)

    connection.commit()
    connection.close()

def save_alert(alert):
    connection = sqlite3.connect(DB_FILE)

    cutoff = (
        datetime.now() - timedelta(minutes=5)
    ).strftime("%Y-%m-%d %H:%M:%S")

    alert_source = alert.get("source_type", "Test")

    existing = connection.execute("""
        SELECT id FROM alerts
        WHERE alert_type = ?
        AND source_ip = ?
        AND destination_ip = ?
        AND details = ?
        AND alert_source = ?
        AND timestamp >= ?
    """, (
        alert["type"],
        alert["source"],
        alert["destination"],
        alert["details"],
        alert_source,
        cutoff
    )).fetchone()

    if existing:
        connection.close()
        return False

    connection.execute("""
        INSERT INTO alerts (
            timestamp,
            alert_type,
            source_ip,
            destination_ip,
            details,
            severity,
            alert_source
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        alert["type"],
        alert["source"],
        alert["destination"],
        alert["details"],
        alert["severity"],
        alert_source
    ))

    connection.commit()
    connection.close()
    return True

def get_alerts():
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row

    rows = connection.execute("""
        SELECT * FROM alerts
        ORDER BY id DESC
    """).fetchall()

    connection.close()
    return rows
