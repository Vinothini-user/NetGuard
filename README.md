# NetGuard – Network Intrusion Detection and Suspicious Traffic Monitoring System

## Project Overview

NetGuard is a Python-based Network Intrusion Detection System (NIDS) designed to monitor network traffic, identify suspicious communication patterns, and generate security alerts.

It combines rule-based intrusion detection and Machine Learning anomaly detection with a Flask-based dashboard.

## Key Features

- Live network packet capture using Scapy.
- Network traffic analysis and feature extraction.
- Rule-based detection of port scanning and repeated connections.
- Detection of unusually large packets.
- Machine Learning anomaly detection using Isolation Forest.
- SQLite-based security alert management.
- Duplicate alert prevention.
- Interactive Flask dashboard.
- System testing and ML evaluation.

## Technology Stack

- Python
- Flask
- Scapy
- NumPy and Pandas
- Scikit-learn
- Joblib
- SQLite
- HTML, CSS and JavaScript
- Kali Linux

## Machine Learning

NetGuard uses the Isolation Forest algorithm to identify potentially unusual network traffic.

The model analyzes packet size, source port, destination port and protocol code.

An anomaly indicates unusual behavior, not necessarily a confirmed cyberattack.

## Installation

Clone the repository:

    git clone https://github.com/Vinothini-user/NetGuard.git
    cd NetGuard

Create a virtual environment:

    python3 -m venv venv
    source venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Start the application:

    python app.py

Open http://127.0.0.1:5000 in your browser.

Live packet capture may require appropriate network-interface permissions.

## Project Structure

- app.py – Flask dashboard application
- data/ – Traffic datasets
- models/ – Trained ML models
- src/capture/ – Packet capture
- src/detection/ – Intrusion and anomaly detection
- src/analysis/ – Traffic feature extraction
- src/monitoring/ – Automatic monitoring
- src/database/ – Alert database
- src/testing/ – Testing and evaluation
- static/ – CSS and JavaScript
- templates/ – HTML templates

## Testing

One ML test run analyzed 247 traffic records:
- 222 classified as normal.
- 25 classified as potential anomalies.

Results may vary depending on the traffic dataset.

## Security Notice

This project is intended for educational purposes and authorized network-security monitoring. Only monitor networks for which you have permission.

## Author

**Vinothini**

GitHub: https://github.com/Vinothini-user

LinkedIn: https://www.linkedin.com/in/vinothinipofficial/
