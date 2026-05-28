import base64
import json
import os
from datetime import datetime, timezone
from uuid import uuid4

import boto3


s3 = boto3.client("s3")

BUCKET_NAME = os.environ["THREAT_LAKE_BUCKET"]


SUSPICIOUS_COUNTRIES = {"Russia", "China", "North Korea", "Iran"}
SUSPICIOUS_PORTS = {23, 445, 3389, 4444, 8080, 9001}
SUSPICIOUS_API_ACTIONS = {
    "AttachUserPolicy",
    "CreateAccessKey",
    "PutBucketPolicy",
    "AuthorizeSecurityGroupIngress",
    "DeleteTrail",
}


def score_event(event):
    risk_score = 0
    reasons = []

    event_type = event.get("event_type")

    if event.get("country") in SUSPICIOUS_COUNTRIES:
        risk_score += 25
        reasons.append("Activity from suspicious country")

    if event_type == "login_failed":
        risk_score += 15
        reasons.append("Failed login attempt")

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

        if event.get("user_role") == "admin" and event.get("mfa_used") is False:
            risk_score += 25
            reasons.append("Admin API activity without MFA")

    return min(risk_score, 100), reasons


def write_alerts_to_s3(alerts):
    if not alerts:
        return None

    now = datetime.now(timezone.utc)

    key = (
        "curated/streaming_alerts/"
        f"year={now.year}/"
        f"month={now.month:02}/"
        f"day={now.day:02}/"
        f"alerts-{uuid4()}.jsonl"
    )

    body = "\n".join(json.dumps(alert) for alert in alerts) + "\n"

    s3.put_object(
        Bucket=BUCKET_NAME,
        Key=key,
        Body=body.encode("utf-8"),
        ContentType="application/json",
    )

    return key


def lambda_handler(event, context):
    alerts = []
    processed_count = 0

    for record in event.get("Records", []):
        processed_count += 1

        payload = base64.b64decode(record["kinesis"]["data"]).decode("utf-8")
        security_event = json.loads(payload)

        risk_score, reasons = score_event(security_event)

        if risk_score >= 50:
            alert = {
                "alert_id": str(uuid4()),
                "detected_at": datetime.now(timezone.utc).isoformat(),
                "event_id": security_event.get("event_id"),
                "timestamp": security_event.get("timestamp"),
                "event_type": security_event.get("event_type"),
                "user_id": security_event.get("user_id"),
                "user_role": security_event.get("user_role"),
                "department": security_event.get("department"),
                "device_id": security_event.get("device_id"),
                "source_ip": security_event.get("source_ip"),
                "country": security_event.get("country"),
                "risk_score": risk_score,
                "alert_reasons": reasons,
                "original_label": security_event.get("label"),
                "attack_type": security_event.get("attack_type"),
            }

            alerts.append(alert)

    s3_key = write_alerts_to_s3(alerts)

    return {
        "processed_records": processed_count,
        "alerts_generated": len(alerts),
        "s3_alert_key": s3_key,
    }