import os
from datetime import datetime

from detection_rules import detect_bruteforce
from correlation_engine import correlate_events


def load_logs():

    events = []

    log_files = [
        "sample_logs/windows_auth.log",
        "sample_logs/linux_auth.log",
        "sample_logs/firewall.log"
    ]

    for file in log_files:

        if os.path.exists(file):

            with open(file, "r") as f:
                events.extend(f.readlines())

    return events


def generate_report(alerts):

    os.makedirs("reports", exist_ok=True)

    date = datetime.now().strftime("%Y%m%d")

    report = f"reports/siem-alert-report-{date}.txt"

    with open(report, "w") as f:

        f.write("Mini SIEM Alert Report\n")
        f.write(f"Generated: {datetime.now()}\n\n")

        for alert in alerts:

            f.write(f"Severity: {alert['severity']}\n")
            f.write(f"Type: {alert['type']}\n")

            if "ip" in alert:
                f.write(f"Source IP: {alert['ip']}\n")

            if "description" in alert:
                f.write(f"Description: {alert['description']}\n")

            if "evidence" in alert:
                f.write(f"Evidence: {alert['evidence']}\n")

            f.write("\n")

    return report


def main():

    events = load_logs()

    alerts = []

    alerts.extend(detect_bruteforce(events))

    alerts.extend(correlate_events(events))

    report = generate_report(alerts)

    print(f"[OK] SIEM alert report generated: {report}")


if __name__ == "__main__":
    main()