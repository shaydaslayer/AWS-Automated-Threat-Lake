import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


PIPELINE_STEPS = [
    {
        "name": "Generate synthetic security logs",
        "script": BASE_DIR / "src" / "generators" / "security_log_generator.py",
    },
    {
        "name": "Run local rule-based threat detector",
        "script": BASE_DIR / "src" / "detection" / "local_threat_detector.py",
    },
    {
        "name": "Build event/user/IP/device/department features",
        "script": BASE_DIR / "src" / "features" / "build_features.py",
    },
    {
        "name": "Ingest CICIDS2017 benchmark dataset",
        "script": BASE_DIR / "src" / "ingestion" / "ingest_cicids2017.py",
    },
    {
        "name": "Train event-level ML model",
        "script": BASE_DIR / "src" / "ml" / "train_event_model.py",
    },
    {
        "name": "Train entity-level ML models",
        "script": BASE_DIR / "src" / "ml" / "train_entity_models.py",
    },
    {
        "name": "Train behavior-only ML models",
        "script": BASE_DIR / "src" / "ml" / "train_behavior_only_models.py",
    },
    {
        "name": "Train CICIDS2017 network intrusion model",
        "script": BASE_DIR / "src" / "ml" / "train_cicids2017_model.py",
    },
    {
        "name": "Build consolidated model comparison report",
        "script": BASE_DIR / "src" / "reporting" / "build_model_comparison_report.py",
    },
]


def run_step(step):
    print("\n" + "=" * 80)
    print(f"STEP: {step['name']}")
    print("=" * 80)

    result = subprocess.run(
        [sys.executable, str(step["script"])],
        cwd=BASE_DIR,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(f"Pipeline failed at step: {step['name']}")


def main():
    print("Starting local cybersecurity threat detection pipeline...")

    for step in PIPELINE_STEPS:
        run_step(step)

    print("\n" + "=" * 80)
    print("Local pipeline completed successfully.")
    print("=" * 80)

    print("\nGenerated outputs:")
    print("data/sample_raw/security_events.jsonl")
    print("data/sample_curated/threat_alerts.jsonl")
    print("data/sample_processed/event_features.csv")
    print("data/sample_processed/user_risk_features.csv")
    print("data/sample_processed/ip_risk_features.csv")
    print("data/sample_processed/device_risk_features.csv")
    print("models/*.joblib")
    print("reports/*.csv")
    print("reports/*.txt")


if __name__ == "__main__":
    main()