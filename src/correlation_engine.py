def correlate_events(events):

    alerts = []

    failed = False
    success = False

    for event in events:

        if "4625" in event or "Failed password" in event:
            failed = True

        if "4624" in event or "Accepted password" in event:
            success = True

    if failed and success:

        alerts.append({
            "severity": "HIGH",
            "type": "Possible Account Compromise",
            "description": "Multiple failed logins followed by successful login"
        })

    return alerts