import subprocess
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]

# Change this if your actual S3 bucket name is different.
BUCKET_NAME = "aws-automated-threat-lake-shaydaslayer"


UPLOADS = [
    {
        "local": BASE_DIR / "data" / "sample_raw" / "security_events.jsonl",
        "s3": f"s3://{BUCKET_NAME}/raw/synthetic/security_events/security_events.jsonl",
    },
    {
        "local": BASE_DIR / "data" / "sample_curated" / "threat_alerts.jsonl",
        "s3": f"s3://{BUCKET_NAME}/curated/alerts/threat_alerts.jsonl",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "event_features.csv",
        "s3": f"s3://{BUCKET_NAME}/processed/event_features/event_features.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "user_risk_features.csv",
        "s3": f"s3://{BUCKET_NAME}/processed/user_risk_features/user_risk_features.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "ip_risk_features.csv",
        "s3": f"s3://{BUCKET_NAME}/processed/ip_risk_features/ip_risk_features.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "device_risk_features.csv",
        "s3": f"s3://{BUCKET_NAME}/processed/device_risk_features/device_risk_features.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "department_risk_features.csv",
        "s3": f"s3://{BUCKET_NAME}/processed/department_risk_features/department_risk_features.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "device_profile_features.csv",
        "s3": f"s3://{BUCKET_NAME}/processed/device_profile_features/device_profile_features.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "hourly_threat_summary.csv",
        "s3": f"s3://{BUCKET_NAME}/curated/analytics/hourly_threat_summary.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "daily_threat_summary.csv",
        "s3": f"s3://{BUCKET_NAME}/curated/analytics/daily_threat_summary.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "attack_campaign_summary.csv",
        "s3": f"s3://{BUCKET_NAME}/curated/analytics/attack_campaign_summary.csv",
    },
    {
        "local": BASE_DIR / "data" / "sample_processed" / "cicids2017_network_flows.csv",
        "s3": f"s3://{BUCKET_NAME}/raw/cicids2017/network_flows/cicids2017_network_flows.csv",
    },
    {
        "local": BASE_DIR / "reports" / "model_comparison_report.csv",
        "s3": f"s3://{BUCKET_NAME}/reports/model_comparison_report.csv",
    },
    {
        "local": BASE_DIR / "reports" / "model_comparison_summary.md",
        "s3": f"s3://{BUCKET_NAME}/reports/model_comparison_summary.md",
    },
]


def run_command(command):
    print()
    print("Running command:")
    print(" ".join(command))

    result = subprocess.run(command, text=True)

    if result.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(command)}")


def upload_file(local_path, s3_path):
    if not local_path.exists():
        print(f"Skipping missing file: {local_path}")
        return

    run_command(
        [
            "aws",
            "s3",
            "cp",
            str(local_path),
            s3_path,
        ]
    )


def main():
    print(f"Uploading project outputs to S3 bucket: {BUCKET_NAME}")

    for upload in UPLOADS:
        upload_file(upload["local"], upload["s3"])

    print()
    print("Upload complete.")


if __name__ == "__main__":
    main()