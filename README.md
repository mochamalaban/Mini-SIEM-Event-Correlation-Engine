# Mini SIEM Event Correlation Engine

A lightweight Security Information and Event Management (SIEM) simulation tool that ingests log files, applies detection rules, correlates security events, and generates alert reports.

This project demonstrates a simplified SOC workflow by detecting suspicious behavior such as brute-force login attempts and possible account compromise using event correlation.

Features:
- Log ingestion from multiple sources (Windows, Linux, Firewall)
- Detection rules for suspicious activity
- Event correlation to identify potential incidents
- Automated alert report generation

The SIEM engine reads logs from the `sample_logs/` directory and outputs alerts to the `reports/` directory.

## Installation

Clone the repository:

git clone https://github.com/mochamalaban/mini-siem-event-correlation-engine.git

Navigate into the project directory:

cd mini-siem-event-correlation-engine

Install dependencies:

pip install -r requirements.txt

## Running the SIEM Engine

Run the engine with:

python src/siem_engine.py

After execution, the generated alert report will appear in:

reports/

## Sample Logs

The engine processes logs located in:

sample_logs/

Example log sources include:
- windows_auth.log
- linux_auth.log
- firewall.log

## Example Alert

Severity: HIGH  
Type: Brute Force Attempt  
Source IP: 41.90.1.10  
Evidence: 5 failed login attempts

## Author
Laban Mochama

Cybersecurity | Threat Detection | Incident Response | Security Automation