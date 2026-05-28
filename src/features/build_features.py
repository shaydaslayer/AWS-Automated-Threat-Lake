import json
from pathlib import Path

import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[2]

RAW_EVENTS_FILE = BASE_DIR / "data" / "sample_raw" / "security_events.jsonl"

PROCESSED_DIR = BASE_DIR / "data" / "sample_processed"
PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

EVENT_FEATURES_FILE = PROCESSED_DIR / "event_features.csv"
USER_FEATURES_FILE = PROCESSED_DIR / "user_risk_features.csv"
IP_FEATURES_FILE = PROCESSED_DIR / "ip_risk_features.csv"
DEVICE_FEATURES_FILE = PROCESSED_DIR / "device_risk_features.csv"

DEPARTMENT_FEATURES_FILE = PROCESSED_DIR / "department_risk_features.csv"
DEVICE_PROFILE_FEATURES_FILE = PROCESSED_DIR / "device_profile_features.csv"
HOURLY_THREAT_SUMMARY_FILE = PROCESSED_DIR / "hourly_threat_summary.csv"
DAILY_THREAT_SUMMARY_FILE = PROCESSED_DIR / "daily_threat_summary.csv"
ATTACK_CAMPAIGN_SUMMARY_FILE = PROCESSED_DIR / "attack_campaign_summary.csv"


SUSPICIOUS_COUNTRIES = {"Russia", "China", "North Korea", "Iran"}

SUSPICIOUS_PORTS = {
    23,
    445,
    3389,
    4444,
    8080,
    9001,
}

SUSPICIOUS_API_ACTIONS = {
    "AttachUserPolicy",
    "CreateAccessKey",
    "PutBucketPolicy",
    "AuthorizeSecurityGroupIngress",
    "DeleteTrail",
}


def load_jsonl(file_path):
    records = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            records.append(json.loads(line))

    return pd.DataFrame(records)


def safe_rate(numerator, denominator):
    return numerator / denominator.replace(0, 1)


def prepare_events(events):
    events = events.copy()

    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce", utc=True)

    optional_columns = {
        "destination_port": None,
        "bytes_out": 0,
        "bytes_in": 0,
        "destination_ip": None,
        "protocol": None,
        "api_action": None,
        "mfa_used": None,
        "success": None,
        "failure_reason": None,
        "department": "unknown",
        "device_type": "unknown",
        "device_os": "unknown",
        "attack_type": "benign",
    }

    for column, default_value in optional_columns.items():
        if column not in events.columns:
            events[column] = default_value

    events["bytes_out"] = events["bytes_out"].fillna(0)
    events["bytes_in"] = events["bytes_in"].fillna(0)

    events["hour"] = events["timestamp"].dt.hour
    events["date"] = events["timestamp"].dt.date.astype(str)
    events["day_of_week"] = events["timestamp"].dt.day_name()
    events["is_after_hours"] = ((events["hour"] < 7) | (events["hour"] > 19)).astype(int)

    events["is_failed_login"] = events["event_type"].eq("login_failed").astype(int)
    events["is_successful_login"] = events["event_type"].eq("login_success").astype(int)
    events["is_network_event"] = events["event_type"].eq("network_connection").astype(int)
    events["is_api_call"] = events["event_type"].eq("api_call").astype(int)

    events["is_admin"] = events["user_role"].eq("admin").astype(int)

    events["is_suspicious_country"] = (
        events["country"].isin(SUSPICIOUS_COUNTRIES).astype(int)
    )

    events["is_suspicious_port"] = (
        events["destination_port"].isin(SUSPICIOUS_PORTS).astype(int)
    )

    events["is_suspicious_api_action"] = (
        events["api_action"].isin(SUSPICIOUS_API_ACTIONS).astype(int)
    )

    events["admin_action_without_mfa"] = (
        (events["user_role"] == "admin")
        & (events["event_type"] == "api_call")
        & (events["mfa_used"] == False)
    ).astype(int)

    events["high_outbound_traffic"] = (events["bytes_out"] > 1_000_000).astype(int)

    events["failed_login_risk"] = events["is_failed_login"] * 15
    events["country_risk"] = events["is_suspicious_country"] * 25
    events["port_risk"] = events["is_suspicious_port"] * 30
    events["api_action_risk"] = events["is_suspicious_api_action"] * 35
    events["mfa_risk"] = events["admin_action_without_mfa"] * 25
    events["traffic_risk"] = events["high_outbound_traffic"] * 30
    events["after_hours_risk"] = events["is_after_hours"] * 5

    events["event_risk_score"] = (
        events["failed_login_risk"]
        + events["country_risk"]
        + events["port_risk"]
        + events["api_action_risk"]
        + events["mfa_risk"]
        + events["traffic_risk"]
        + events["after_hours_risk"]
    )

    events["event_risk_score"] = events["event_risk_score"].clip(upper=100)

    events["risk_band"] = pd.cut(
        events["event_risk_score"],
        bins=[-1, 20, 49, 74, 100],
        labels=["low", "medium", "high", "critical"],
    )

    return events


def build_user_features(events):
    user_features = (
        events.groupby("user_id")
        .agg(
            user_role=("user_role", "first"),
            department=("department", "first"),
            total_events=("event_id", "count"),
            failed_logins=("is_failed_login", "sum"),
            successful_logins=("is_successful_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            after_hours_events=("is_after_hours", "sum"),
            unique_source_ips=("source_ip", "nunique"),
            unique_devices=("device_id", "nunique"),
            unique_countries=("country", "nunique"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            admin_actions_without_mfa=("admin_action_without_mfa", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            total_bytes_out=("bytes_out", "sum"),
            avg_bytes_out=("bytes_out", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
            avg_event_risk_score=("event_risk_score", "mean"),
            malicious_events=("label", "sum"),
        )
        .reset_index()
    )

    user_features["failed_login_rate"] = safe_rate(
        user_features["failed_logins"], user_features["total_events"]
    )

    user_features["suspicious_country_rate"] = safe_rate(
        user_features["suspicious_country_events"], user_features["total_events"]
    )

    user_features["api_call_rate"] = safe_rate(
        user_features["api_calls"], user_features["total_events"]
    )

    user_features["network_event_rate"] = safe_rate(
        user_features["network_events"], user_features["total_events"]
    )

    user_features["after_hours_rate"] = safe_rate(
        user_features["after_hours_events"], user_features["total_events"]
    )

    user_features["suspicious_activity_count"] = (
        user_features["suspicious_country_events"]
        + user_features["suspicious_port_events"]
        + user_features["suspicious_api_actions"]
        + user_features["admin_actions_without_mfa"]
        + user_features["high_outbound_traffic_events"]
    )

    user_features["user_risk_score"] = (
        user_features["failed_logins"] * 4
        + user_features["suspicious_country_events"] * 6
        + user_features["suspicious_port_events"] * 7
        + user_features["suspicious_api_actions"] * 8
        + user_features["admin_actions_without_mfa"] * 7
        + user_features["high_outbound_traffic_events"] * 6
        + user_features["after_hours_events"] * 1
    ).clip(upper=100)

    user_features["label"] = (user_features["malicious_events"] > 0).astype(int)

    return user_features


def build_ip_features(events):
    ip_features = (
        events.groupby("source_ip")
        .agg(
            total_events=("event_id", "count"),
            unique_users=("user_id", "nunique"),
            unique_devices=("device_id", "nunique"),
            unique_countries=("country", "nunique"),
            failed_logins=("is_failed_login", "sum"),
            successful_logins=("is_successful_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            after_hours_events=("is_after_hours", "sum"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            total_bytes_out=("bytes_out", "sum"),
            avg_bytes_out=("bytes_out", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
            avg_event_risk_score=("event_risk_score", "mean"),
            malicious_events=("label", "sum"),
        )
        .reset_index()
    )

    ip_features["failed_login_rate"] = safe_rate(
        ip_features["failed_logins"], ip_features["total_events"]
    )

    ip_features["suspicious_activity_count"] = (
        ip_features["suspicious_country_events"]
        + ip_features["suspicious_port_events"]
        + ip_features["suspicious_api_actions"]
        + ip_features["high_outbound_traffic_events"]
    )

    ip_features["ip_risk_score"] = (
        ip_features["failed_logins"] * 5
        + ip_features["unique_users"] * 3
        + ip_features["unique_devices"] * 3
        + ip_features["suspicious_country_events"] * 6
        + ip_features["suspicious_port_events"] * 8
        + ip_features["high_outbound_traffic_events"] * 7
        + ip_features["after_hours_events"] * 1
    ).clip(upper=100)

    ip_features["label"] = (ip_features["malicious_events"] > 0).astype(int)

    return ip_features


def build_device_features(events):
    device_features = (
        events.groupby("device_id")
        .agg(
            device_type=("device_type", "first"),
            device_os=("device_os", "first"),
            total_events=("event_id", "count"),
            unique_users=("user_id", "nunique"),
            unique_source_ips=("source_ip", "nunique"),
            unique_countries=("country", "nunique"),
            failed_logins=("is_failed_login", "sum"),
            successful_logins=("is_successful_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            after_hours_events=("is_after_hours", "sum"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            admin_actions_without_mfa=("admin_action_without_mfa", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            total_bytes_out=("bytes_out", "sum"),
            avg_bytes_out=("bytes_out", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
            avg_event_risk_score=("event_risk_score", "mean"),
            malicious_events=("label", "sum"),
        )
        .reset_index()
    )

    device_features["suspicious_activity_count"] = (
        device_features["suspicious_country_events"]
        + device_features["suspicious_port_events"]
        + device_features["suspicious_api_actions"]
        + device_features["admin_actions_without_mfa"]
        + device_features["high_outbound_traffic_events"]
    )

    device_features["device_risk_score"] = (
        device_features["failed_logins"] * 4
        + device_features["unique_users"] * 3
        + device_features["unique_source_ips"] * 2
        + device_features["suspicious_port_events"] * 8
        + device_features["suspicious_api_actions"] * 8
        + device_features["admin_actions_without_mfa"] * 8
        + device_features["high_outbound_traffic_events"] * 7
        + device_features["after_hours_events"] * 1
    ).clip(upper=100)

    device_features["label"] = (device_features["malicious_events"] > 0).astype(int)

    return device_features


def build_department_features(events):
    department_features = (
        events.groupby("department")
        .agg(
            total_events=("event_id", "count"),
            unique_users=("user_id", "nunique"),
            unique_devices=("device_id", "nunique"),
            unique_source_ips=("source_ip", "nunique"),
            failed_logins=("is_failed_login", "sum"),
            successful_logins=("is_successful_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            after_hours_events=("is_after_hours", "sum"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            admin_actions_without_mfa=("admin_action_without_mfa", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            total_bytes_out=("bytes_out", "sum"),
            avg_event_risk_score=("event_risk_score", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
            malicious_events=("label", "sum"),
        )
        .reset_index()
    )

    department_features["malicious_event_rate"] = safe_rate(
        department_features["malicious_events"], department_features["total_events"]
    )

    department_features["after_hours_rate"] = safe_rate(
        department_features["after_hours_events"], department_features["total_events"]
    )

    department_features["department_risk_score"] = (
        department_features["failed_logins"] * 2
        + department_features["suspicious_country_events"] * 5
        + department_features["suspicious_port_events"] * 6
        + department_features["suspicious_api_actions"] * 7
        + department_features["admin_actions_without_mfa"] * 7
        + department_features["high_outbound_traffic_events"] * 6
        + department_features["after_hours_events"] * 1
    ).clip(upper=100)

    department_features["label"] = (
        department_features["malicious_events"] > 0
    ).astype(int)

    return department_features


def build_device_profile_features(events):
    device_profile_features = (
        events.groupby(["device_type", "device_os"])
        .agg(
            total_events=("event_id", "count"),
            unique_devices=("device_id", "nunique"),
            unique_users=("user_id", "nunique"),
            unique_source_ips=("source_ip", "nunique"),
            failed_logins=("is_failed_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            total_bytes_out=("bytes_out", "sum"),
            avg_event_risk_score=("event_risk_score", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
            malicious_events=("label", "sum"),
        )
        .reset_index()
    )

    device_profile_features["malicious_event_rate"] = safe_rate(
        device_profile_features["malicious_events"],
        device_profile_features["total_events"],
    )

    device_profile_features["profile_risk_score"] = (
        device_profile_features["suspicious_port_events"] * 7
        + device_profile_features["suspicious_api_actions"] * 7
        + device_profile_features["high_outbound_traffic_events"] * 6
        + device_profile_features["failed_logins"] * 3
    ).clip(upper=100)

    device_profile_features["label"] = (
        device_profile_features["malicious_events"] > 0
    ).astype(int)
    
    return device_profile_features


def build_hourly_summary(events):
    hourly_summary = (
        events.groupby(["date", "hour"])
        .agg(
            total_events=("event_id", "count"),
            malicious_events=("label", "sum"),
            failed_logins=("is_failed_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            avg_event_risk_score=("event_risk_score", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
        )
        .reset_index()
    )

    hourly_summary["malicious_event_rate"] = safe_rate(
        hourly_summary["malicious_events"], hourly_summary["total_events"]
    )

    return hourly_summary


def build_daily_summary(events):
    daily_summary = (
        events.groupby(["date", "day_of_week"])
        .agg(
            total_events=("event_id", "count"),
            malicious_events=("label", "sum"),
            unique_users=("user_id", "nunique"),
            unique_devices=("device_id", "nunique"),
            unique_source_ips=("source_ip", "nunique"),
            failed_logins=("is_failed_login", "sum"),
            network_events=("is_network_event", "sum"),
            api_calls=("is_api_call", "sum"),
            after_hours_events=("is_after_hours", "sum"),
            suspicious_country_events=("is_suspicious_country", "sum"),
            suspicious_port_events=("is_suspicious_port", "sum"),
            suspicious_api_actions=("is_suspicious_api_action", "sum"),
            high_outbound_traffic_events=("high_outbound_traffic", "sum"),
            total_bytes_out=("bytes_out", "sum"),
            avg_event_risk_score=("event_risk_score", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
        )
        .reset_index()
    )

    daily_summary["malicious_event_rate"] = safe_rate(
        daily_summary["malicious_events"], daily_summary["total_events"]
    )

    daily_summary["after_hours_rate"] = safe_rate(
        daily_summary["after_hours_events"], daily_summary["total_events"]
    )

    return daily_summary


def build_attack_campaign_summary(events):
    attack_events = events[events["attack_type"] != "benign"].copy()

    if attack_events.empty:
        return pd.DataFrame(
            columns=[
                "attack_type",
                "total_events",
                "malicious_events",
                "unique_users",
                "unique_devices",
                "unique_source_ips",
                "first_seen",
                "last_seen",
                "avg_event_risk_score",
                "max_event_risk_score",
            ]
        )

    campaign_summary = (
        attack_events.groupby("attack_type")
        .agg(
            total_events=("event_id", "count"),
            malicious_events=("label", "sum"),
            unique_users=("user_id", "nunique"),
            unique_devices=("device_id", "nunique"),
            unique_source_ips=("source_ip", "nunique"),
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
            avg_event_risk_score=("event_risk_score", "mean"),
            max_event_risk_score=("event_risk_score", "max"),
            total_bytes_out=("bytes_out", "sum"),
        )
        .reset_index()
    )

    campaign_summary["malicious_event_rate"] = safe_rate(
        campaign_summary["malicious_events"], campaign_summary["total_events"]
    )

    campaign_summary["duration_minutes"] = (
        campaign_summary["last_seen"] - campaign_summary["first_seen"]
    ).dt.total_seconds() / 60

    return campaign_summary


def main():
    raw_events = load_jsonl(RAW_EVENTS_FILE)

    print(f"Loaded {len(raw_events)} raw security events")

    event_features = prepare_events(raw_events)

    user_features = build_user_features(event_features)
    ip_features = build_ip_features(event_features)
    device_features = build_device_features(event_features)
    department_features = build_department_features(event_features)
    device_profile_features = build_device_profile_features(event_features)
    hourly_summary = build_hourly_summary(event_features)
    daily_summary = build_daily_summary(event_features)
    attack_campaign_summary = build_attack_campaign_summary(event_features)

    event_features.to_csv(EVENT_FEATURES_FILE, index=False)
    user_features.to_csv(USER_FEATURES_FILE, index=False)
    ip_features.to_csv(IP_FEATURES_FILE, index=False)
    device_features.to_csv(DEVICE_FEATURES_FILE, index=False)

    department_features.to_csv(DEPARTMENT_FEATURES_FILE, index=False)
    device_profile_features.to_csv(DEVICE_PROFILE_FEATURES_FILE, index=False)
    hourly_summary.to_csv(HOURLY_THREAT_SUMMARY_FILE, index=False)
    daily_summary.to_csv(DAILY_THREAT_SUMMARY_FILE, index=False)
    attack_campaign_summary.to_csv(ATTACK_CAMPAIGN_SUMMARY_FILE, index=False)

    print("\nSaved feature tables:")
    print(f"Event features:             {EVENT_FEATURES_FILE}")
    print(f"User features:              {USER_FEATURES_FILE}")
    print(f"IP features:                {IP_FEATURES_FILE}")
    print(f"Device features:            {DEVICE_FEATURES_FILE}")
    print(f"Department features:        {DEPARTMENT_FEATURES_FILE}")
    print(f"Device profile features:    {DEVICE_PROFILE_FEATURES_FILE}")
    print(f"Hourly threat summary:      {HOURLY_THREAT_SUMMARY_FILE}")
    print(f"Daily threat summary:       {DAILY_THREAT_SUMMARY_FILE}")
    print(f"Attack campaign summary:    {ATTACK_CAMPAIGN_SUMMARY_FILE}")

    print("\nTable sizes:")
    print(f"Event rows:                 {len(event_features)}")
    print(f"User rows:                  {len(user_features)}")
    print(f"IP rows:                    {len(ip_features)}")
    print(f"Device rows:                {len(device_features)}")
    print(f"Department rows:            {len(department_features)}")
    print(f"Device profile rows:        {len(device_profile_features)}")
    print(f"Hourly summary rows:        {len(hourly_summary)}")
    print(f"Daily summary rows:         {len(daily_summary)}")
    print(f"Attack campaign rows:       {len(attack_campaign_summary)}")

    print("\nTop risky departments:")
    print(
        department_features.sort_values(
            by="department_risk_score", ascending=False
        ).head()
    )

    print("\nAttack campaign summary:")
    print(attack_campaign_summary)


if __name__ == "__main__":
    main()