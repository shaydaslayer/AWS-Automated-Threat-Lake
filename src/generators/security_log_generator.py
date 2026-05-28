import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from faker import Faker

fake = Faker()

BASE_DIR = Path(__file__).resolve().parents[2]
OUTPUT_DIR = BASE_DIR / "data" / "sample_raw"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = OUTPUT_DIR / "security_events.jsonl"


DEPARTMENTS = [
    "engineering",
    "finance",
    "hr",
    "security",
    "sales",
    "operations",
    "executive",
]

NORMAL_COUNTRIES = [
    "United States",
    "Canada",
    "United Kingdom",
    "Germany",
    "Japan",
    "Australia",
]

SUSPICIOUS_COUNTRIES = [
    "Russia",
    "China",
    "North Korea",
    "Iran",
]

NORMAL_PORTS = [80, 443, 53, 22]
SUSPICIOUS_PORTS = [23, 445, 3389, 4444, 8080, 9001]

NORMAL_API_ACTIONS = [
    "GetObject",
    "ListBuckets",
    "DescribeInstances",
    "ListUsers",
    "GetCallerIdentity",
    "DescribeSecurityGroups",
]

SUSPICIOUS_API_ACTIONS = [
    "AttachUserPolicy",
    "CreateAccessKey",
    "PutBucketPolicy",
    "AuthorizeSecurityGroupIngress",
    "DeleteTrail",
]


def make_event_id():
    return str(uuid.uuid4())


def iso_time(dt):
    return dt.isoformat()


def build_enterprise_users(num_users=250, num_admins=15):
    users = []

    for i in range(1, num_users + 1):
        department = random.choice(DEPARTMENTS)

        users.append(
            {
                "user_id": f"user_{i:04}",
                "role": "employee",
                "department": department,
                "home_country": random.choice(["United States", "Canada"]),
            }
        )

    for i in range(1, num_admins + 1):
        users.append(
            {
                "user_id": f"admin_{i:03}",
                "role": "admin",
                "department": random.choice(["security", "engineering", "operations"]),
                "home_country": "United States",
            }
        )

    return users


def build_devices(num_devices=400):
    devices = []

    for i in range(1, num_devices + 1):
        devices.append(
            {
                "device_id": f"device_{i:04}",
                "device_type": random.choice(["laptop", "desktop", "server", "workstation"]),
                "os": random.choice(["Windows", "macOS", "Linux"]),
            }
        )

    return devices


USERS = build_enterprise_users()
DEVICES = build_devices()


def random_user():
    return random.choice(USERS)


def random_device():
    return random.choice(DEVICES)


def make_base_event(timestamp, log_type, event_type, user=None, device=None, label=0, attack_type="benign"):
    if user is None:
        user = random_user()

    if device is None:
        device = random_device()

    return {
        "event_id": make_event_id(),
        "timestamp": iso_time(timestamp),
        "log_type": log_type,
        "event_type": event_type,
        "user_id": user["user_id"],
        "user_role": user["role"],
        "department": user["department"],
        "device_id": device["device_id"],
        "device_type": device["device_type"],
        "device_os": device["os"],
        "source_ip": fake.ipv4_public(),
        "country": user["home_country"],
        "label": label,
        "attack_type": attack_type,
    }


def generate_normal_auth_event(timestamp):
    user = random_user()

    success = random.random() > 0.06

    event = make_base_event(
        timestamp=timestamp,
        log_type="auth",
        event_type="login_success" if success else "login_failed",
        user=user,
        label=0,
        attack_type="benign",
    )

    event["success"] = success
    event["failure_reason"] = None if success else random.choice(
        ["invalid_password", "expired_password", "account_locked"]
    )

    if random.random() < 0.92:
        event["country"] = user["home_country"]
    else:
        event["country"] = random.choice(NORMAL_COUNTRIES)

    return event


def generate_normal_network_event(timestamp):
    user = random_user()
    device = random_device()

    event = make_base_event(
        timestamp=timestamp,
        log_type="network",
        event_type="network_connection",
        user=user,
        device=device,
        label=0,
        attack_type="benign",
    )

    event["source_ip"] = fake.ipv4_private()
    event["destination_ip"] = fake.ipv4_public()
    event["destination_port"] = random.choice(NORMAL_PORTS)
    event["protocol"] = random.choice(["TCP", "UDP"])
    event["bytes_out"] = random.randint(500, 200_000)
    event["bytes_in"] = random.randint(100, 300_000)

    return event


def generate_normal_cloud_api_event(timestamp):
    user = random_user()

    event = make_base_event(
        timestamp=timestamp,
        log_type="cloud_api",
        event_type="api_call",
        user=user,
        label=0,
        attack_type="benign",
    )

    event["api_action"] = random.choice(NORMAL_API_ACTIONS)
    event["resource"] = f"arn:aws:example::{fake.random_number(digits=12)}:resource/standard"
    event["mfa_used"] = random.random() > 0.08

    return event


def generate_benign_false_positive_event(timestamp):
    """
    These are not attacks, but they look somewhat suspicious.
    This makes the ML problem more realistic.
    """

    event_type = random.choice(["network_connection", "api_call", "login_success"])

    if event_type == "network_connection":
        user = random_user()

        event = make_base_event(
            timestamp=timestamp,
            log_type="network",
            event_type="network_connection",
            user=user,
            label=0,
            attack_type="benign_false_positive",
        )

        event["source_ip"] = fake.ipv4_private()
        event["destination_ip"] = fake.ipv4_public()
        event["destination_port"] = random.choice([443, 8080])
        event["protocol"] = "TCP"
        event["bytes_out"] = random.randint(1_000_000, 4_000_000)
        event["bytes_in"] = random.randint(1000, 50_000)

        return event

    if event_type == "api_call":
        admin_users = [u for u in USERS if u["role"] == "admin"]
        user = random.choice(admin_users)

        event = make_base_event(
            timestamp=timestamp,
            log_type="cloud_api",
            event_type="api_call",
            user=user,
            label=0,
            attack_type="benign_false_positive",
        )

        event["api_action"] = random.choice(["AttachUserPolicy", "CreateAccessKey"])
        event["resource"] = f"arn:aws:iam::{fake.random_number(digits=12)}:resource/maintenance"
        event["mfa_used"] = True

        return event

    user = random_user()

    event = make_base_event(
        timestamp=timestamp,
        log_type="auth",
        event_type="login_success",
        user=user,
        label=0,
        attack_type="benign_false_positive",
    )

    event["country"] = random.choice(["Germany", "United Kingdom", "Japan"])
    event["success"] = True
    event["failure_reason"] = None

    return event


def generate_normal_event(timestamp):
    event_category = random.choices(
        ["auth", "network", "cloud_api", "benign_false_positive"],
        weights=[0.40, 0.38, 0.17, 0.05],
        k=1,
    )[0]

    if event_category == "auth":
        return generate_normal_auth_event(timestamp)

    if event_category == "network":
        return generate_normal_network_event(timestamp)

    if event_category == "cloud_api":
        return generate_normal_cloud_api_event(timestamp)

    return generate_benign_false_positive_event(timestamp)


def generate_brute_force_attack(start_time):
    events = []
    target_user = random.choice([u for u in USERS if u["role"] == "employee"])
    attacker_ip = fake.ipv4_public()
    attacker_country = random.choice(SUSPICIOUS_COUNTRIES)

    for i in range(random.randint(12, 30)):
        timestamp = start_time + timedelta(seconds=i * random.randint(4, 12))

        event = make_base_event(
            timestamp=timestamp,
            log_type="auth",
            event_type="login_failed",
            user=target_user,
            label=1,
            attack_type="brute_force",
        )

        event["source_ip"] = attacker_ip
        event["country"] = attacker_country
        event["success"] = False
        event["failure_reason"] = "invalid_password"

        events.append(event)

    if random.random() < 0.35:
        success_time = start_time + timedelta(minutes=random.randint(3, 7))

        event = make_base_event(
            timestamp=success_time,
            log_type="auth",
            event_type="login_success",
            user=target_user,
            label=1,
            attack_type="brute_force_success",
        )

        event["source_ip"] = attacker_ip
        event["country"] = attacker_country
        event["success"] = True
        event["failure_reason"] = None

        events.append(event)

    return events


def generate_impossible_travel_attack(start_time):
    events = []
    user = random_user()

    first_login = make_base_event(
        timestamp=start_time,
        log_type="auth",
        event_type="login_success",
        user=user,
        label=0,
        attack_type="benign",
    )

    first_login["country"] = user["home_country"]
    first_login["success"] = True
    first_login["failure_reason"] = None

    second_login = make_base_event(
        timestamp=start_time + timedelta(minutes=random.randint(5, 25)),
        log_type="auth",
        event_type="login_success",
        user=user,
        label=1,
        attack_type="impossible_travel",
    )

    second_login["country"] = random.choice(SUSPICIOUS_COUNTRIES)
    second_login["success"] = True
    second_login["failure_reason"] = None

    events.extend([first_login, second_login])

    return events


def generate_port_scan_attack(start_time):
    events = []
    attacker_ip = fake.ipv4_public()
    device = random_device()

    ports_to_scan = [
        21, 22, 23, 25, 53, 80, 110, 139, 143, 443,
        445, 1433, 1521, 3306, 3389, 4444, 5432, 5900,
        8080, 9001
    ]

    for i, port in enumerate(ports_to_scan):
        timestamp = start_time + timedelta(seconds=i * random.randint(2, 7))

        event = make_base_event(
            timestamp=timestamp,
            log_type="network",
            event_type="network_connection",
            user=random_user(),
            device=device,
            label=1,
            attack_type="port_scan",
        )

        event["source_ip"] = attacker_ip
        event["destination_ip"] = fake.ipv4_private()
        event["destination_port"] = port
        event["protocol"] = "TCP"
        event["bytes_out"] = random.randint(50, 4000)
        event["bytes_in"] = random.randint(0, 700)

        events.append(event)

    return events


def generate_data_exfiltration_attack(start_time):
    events = []
    compromised_user = random_user()
    compromised_device = random_device()
    destination_ip = fake.ipv4_public()

    for i in range(random.randint(8, 18)):
        timestamp = start_time + timedelta(minutes=i * random.randint(1, 4))

        event = make_base_event(
            timestamp=timestamp,
            log_type="network",
            event_type="network_connection",
            user=compromised_user,
            device=compromised_device,
            label=1,
            attack_type="data_exfiltration",
        )

        event["source_ip"] = fake.ipv4_private()
        event["destination_ip"] = destination_ip
        event["destination_port"] = random.choice([443, 8080, 4444])
        event["protocol"] = "TCP"
        event["bytes_out"] = random.randint(2_000_000, 25_000_000)
        event["bytes_in"] = random.randint(100, 6000)

        events.append(event)

    return events


def generate_suspicious_iam_attack(start_time):
    events = []
    admin_users = [u for u in USERS if u["role"] == "admin"]
    admin_user = random.choice(admin_users)
    attacker_ip = fake.ipv4_public()
    attacker_country = random.choice(SUSPICIOUS_COUNTRIES)

    for i in range(random.randint(4, 10)):
        timestamp = start_time + timedelta(minutes=i * random.randint(1, 4))

        event = make_base_event(
            timestamp=timestamp,
            log_type="cloud_api",
            event_type="api_call",
            user=admin_user,
            label=1,
            attack_type="suspicious_iam_activity",
        )

        event["source_ip"] = attacker_ip
        event["country"] = attacker_country
        event["api_action"] = random.choice(SUSPICIOUS_API_ACTIONS)
        event["resource"] = f"arn:aws:iam::{fake.random_number(digits=12)}:resource/sensitive"
        event["mfa_used"] = False

        events.append(event)

    return events


def generate_attack_campaign(start_time):
    attack_type = random.choice(
        [
            "brute_force",
            "impossible_travel",
            "port_scan",
            "data_exfiltration",
            "suspicious_iam_activity",
        ]
    )

    if attack_type == "brute_force":
        return generate_brute_force_attack(start_time)

    if attack_type == "impossible_travel":
        return generate_impossible_travel_attack(start_time)

    if attack_type == "port_scan":
        return generate_port_scan_attack(start_time)

    if attack_type == "data_exfiltration":
        return generate_data_exfiltration_attack(start_time)

    return generate_suspicious_iam_attack(start_time)


def generate_dataset(num_normal_events=15000, num_attack_campaigns=45):
    events = []

    start_time = datetime.now(timezone.utc) - timedelta(days=7)

    for _ in range(num_normal_events):
        offset_seconds = random.randint(0, 7 * 24 * 60 * 60)
        timestamp = start_time + timedelta(seconds=offset_seconds)
        events.append(generate_normal_event(timestamp))

    for _ in range(num_attack_campaigns):
        offset_seconds = random.randint(0, 7 * 24 * 60 * 60)
        attack_start_time = start_time + timedelta(seconds=offset_seconds)
        events.extend(generate_attack_campaign(attack_start_time))

    events.sort(key=lambda event: event["timestamp"])

    return events


def save_jsonl(events):
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event) + "\n")

    print(f"Generated {len(events)} security events")
    print(f"Saved to: {OUTPUT_FILE}")

    label_counts = {0: 0, 1: 0}
    attack_type_counts = {}

    for event in events:
        label_counts[event["label"]] += 1
        attack_type = event["attack_type"]
        attack_type_counts[attack_type] = attack_type_counts.get(attack_type, 0) + 1

    print("\nLabel counts:")
    print(label_counts)

    print("\nAttack type counts:")
    for attack_type, count in sorted(attack_type_counts.items()):
        print(f"{attack_type}: {count}")


if __name__ == "__main__":
    generated_events = generate_dataset(
        num_normal_events=15000,
        num_attack_campaigns=45,
    )
    save_jsonl(generated_events)