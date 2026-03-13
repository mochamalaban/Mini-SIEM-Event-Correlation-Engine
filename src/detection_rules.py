def detect_bruteforce(events):

    alerts = []

    failed_counts = {}

    for event in events:

        if "4625" in event or "Failed password" in event:

            ip = extract_ip(event)

            if ip:
                failed_counts[ip] = failed_counts.get(ip, 0) + 1

    for ip, count in failed_counts.items():

        if count >= 5:

            alerts.append({
                "severity": "HIGH",
                "type": "Brute Force Attempt",
                "ip": ip,
                "evidence": f"{count} failed login attempts"
            })

    return alerts


def extract_ip(line):

    parts = line.split()

    for part in parts:
        if "." in part:
            return part.replace("IP=", "").replace("SRC=", "")

    return None