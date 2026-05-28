import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import boto3


BASE_DIR = Path(__file__).resolve().parents[2]

DELIVERY_STREAM_NAME = "threat-lake-security-events-firehose"


USERS = [
    {"user_id": "user_001", "role": "employee", "department": "engineering"},
    {"user_id": "user_002", "role": "employee", "department": "finance"},
    {"user_id": "user_003", "role": "analyst", "department": "security"},
    {"user_id": "admin_001", "role": "admin", "department": "security"},
]

DEVICES = ["device_001", "device_002", "device_003", "device_004"]

COUNTRIES = ["United States", "Canada", "Germany", "Japan"]
SUSPICIOUS_COUNTRIES = ["Russia", "China", "North Korea", "Iran"]

NORMAL_PORTS = [80, 443, 53, 22]
SUSPICIOUS_PORTS = [23, 445, 3389, 4444]

NORMAL_API_ACTIONS = ["GetObject", "ListBuckets", "DescribeInstances"]
SUSPICIOUS_API_ACTIONS = ["AttachUserPolicy", "CreateAccessKey", "DeleteTrail"]


def make_event():
    user = random.choice(USERS)
    event_type = random.choice(
        ["login_success", "login_failed", "network_connection", "api_call"]
    )

    is_malicious = random.random() < 0.15

    event = {
        "event_id": f"stream-{int(time.time() * 1000)}-{random.randint(1000, 9999)}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "log_type": "streaming_security_event",
        "event_type": event_type,
        "user_id": user["user_id"],
        "user_role": user["role"],
        "department": user["department"],
        "device_id": random.choice(DEVICES),
        "source_ip": f"203.0.113.{random.randint(1, 254)}",
        "country": random.choice(SUSPICIOUS_COUNTRIES if is_malicious else COUNTRIES),
        "label": 1 if is_malicious else 0,
        "attack_type": "streaming_test_attack" if is_malicious else "benign",
    }

    if event_type in ["login_success", "login_failed"]:
        event["success"] = event_type == "login_success"
        event["failure_reason"] = None if event["success"] else "invalid_password"

    if event_type == "network_connection":
        event["destination_ip"] = f"198.51.100.{random.randint(1, 254)}"
        event["destination_port"] = random.choice(
            SUSPICIOUS_PORTS if is_malicious else NORMAL_PORTS
        )
        event["protocol"] = random.choice(["TCP", "UDP"])
        event["bytes_out"] = (
            random.randint(1_000_000, 5_000_000)
            if is_malicious
            else random.randint(500, 150_000)
        )
        event["bytes_in"] = random.randint(100, 200_000)

    if event_type == "api_call":
        event["api_action"] = random.choice(
            SUSPICIOUS_API_ACTIONS if is_malicious else NORMAL_API_ACTIONS
        )
        event["mfa_used"] = False if is_malicious else random.choice([True, True, False])

    return event


def main():
    firehose = boto3.client("firehose")

    print(f"Sending streaming events to Firehose: {DELIVERY_STREAM_NAME}")

    for i in range(100):
        event = make_event()

        response = firehose.put_record(
            DeliveryStreamName=DELIVERY_STREAM_NAME,
            Record={
                "Data": json.dumps(event) + "\n"
            },
        )

        print(
            f"Sent event {i + 1}/100 | "
            f"event_type={event['event_type']} | "
            f"label={event['label']} | "
            f"record_id={response.get('RecordId')}"
        )

        time.sleep(0.2)

    print("Finished sending streaming events.")


if __name__ == "__main__":
    main()