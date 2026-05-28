import json
from collections import defaultdict
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
INPUT_FILE = BASE_DIR / "data" / "sample_raw" / "security_events.jsonl"
OUTPUT_DIR = BASE_DIR / "data" / "sample_curated"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

ALERT_OUTPUT_FILE = OUTPUT_DIR / "threat_alerts.jsonl"


SUSPICIOUS_COUNTRIES = {"Russia", "China", "North Korea", "Iran"}
SUSPICIOUS_PORTS = {445, 3389, 4444}
SUSPICIOUS_API_ACTIONS = {
    "AttachUserPolicy",
    "CreateAccessKey",
    "DeleteTrail",
}


def load_events():
    events = []

    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        for line in f:
            events.append(json.loads(line))

    return events


def detect_threats(events):
    alerts = []

    failed_login_counts = defaultdict(int)

    for event in events:
        user_id = event.get("user_id")
        event_type = event.get("event_type")

        risk_score = 0
        reasons = []

        if event.get("country") in SUSPICIOUS_COUNTRIES:
            risk_score += 25
            reasons.append("Login or activity from suspicious country")

        if event_type == "login_failed":
            failed_login_counts[user_id] += 1

            if failed_login_counts[user_id] >= 5:
                risk_score += 35
                reasons.append("Repeated failed login attempts")

        if event_type == "network_connection":
            if event.get("destination_port") in SUSPICIOUS_PORTS:
                risk_score += 30
                reasons.append("Connection to suspicious destination port")

            if event.get("bytes_out", 0) > 1_000_000:
                risk_score += 30
                reasons.append("High outbound traffic volume")

        if event_type == "api_call":
            if event.get("api_action") in SUSPICIOUS_API_ACTIONS:
                risk_score += 35
                reasons.append("Sensitive cloud API action")

            if event.get("mfa_used") is False and event.get("user_role") == "admin":
                risk_score += 25
                reasons.append("Admin API activity without MFA")

        if risk_score >= 30:
            alert = {
                "event_id": event.get("event_id"),
                "timestamp": event.get("timestamp"),
                "user_id": user_id,
                "user_role": event.get("user_role"),
                "event_type": event_type,
                "source_ip": event.get("source_ip"),
                "risk_score": min(risk_score, 100),
                "alert_reasons": reasons,
                "original_label": event.get("label"),
            }

            alerts.append(alert)

    return alerts


def save_alerts(alerts):
    with open(ALERT_OUTPUT_FILE, "w", encoding="utf-8") as f:
        for alert in alerts:
            f.write(json.dumps(alert) + "\n")

    print(f"Generated {len(alerts)} alerts")
    print(f"Saved alerts to: {ALERT_OUTPUT_FILE}")


if __name__ == "__main__":
    events = load_events()
    alerts = detect_threats(events)
    save_alerts(alerts)