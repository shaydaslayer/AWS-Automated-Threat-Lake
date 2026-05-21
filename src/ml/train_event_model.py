from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split


BASE_DIR = Path(__file__).resolve().parents[2]

EVENT_FEATURES_FILE = BASE_DIR / "data" / "sample_processed" / "event_features.csv"

MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

MODEL_OUTPUT_FILE = MODEL_DIR / "event_threat_model.joblib"
PREDICTIONS_OUTPUT_FILE = REPORT_DIR / "event_model_predictions.csv"
METRICS_OUTPUT_FILE = REPORT_DIR / "event_model_metrics.txt"


FEATURE_COLUMNS = [
    "is_failed_login",
    "is_successful_login",
    "is_network_event",
    "is_api_call",
    "is_admin",
    "is_suspicious_country",
    "is_suspicious_port",
    "is_suspicious_api_action",
    "admin_action_without_mfa",
    "high_outbound_traffic",
    "bytes_out",
    "bytes_in",
    "event_risk_score",
]


def load_dataset():
    df = pd.read_csv(EVENT_FEATURES_FILE)

    missing_columns = [col for col in FEATURE_COLUMNS if col not in df.columns]

    if missing_columns:
        raise ValueError(f"Missing required feature columns: {missing_columns}")

    if "label" not in df.columns:
        raise ValueError("Missing target column: label")

    df = df.dropna(subset=["label"])

    X = df[FEATURE_COLUMNS]
    y = df["label"].astype(int)

    return df, X, y


def train_model(X_train, y_train):
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        random_state=42,
        class_weight="balanced",
    )

    model.fit(X_train, y_train)

    return model


def evaluate_model(model, X_test, y_test):
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1_score": f1_score(y_test, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_test, y_proba),
        "confusion_matrix": confusion_matrix(y_test, y_pred),
        "classification_report": classification_report(y_test, y_pred, zero_division=0),
    }

    return metrics, y_pred, y_proba


def save_metrics(metrics):
    with open(METRICS_OUTPUT_FILE, "w", encoding="utf-8") as file:
        file.write("Event-Level Threat Detection Model Metrics\n")
        file.write("==========================================\n\n")

        file.write(f"Accuracy:  {metrics['accuracy']:.4f}\n")
        file.write(f"Precision: {metrics['precision']:.4f}\n")
        file.write(f"Recall:    {metrics['recall']:.4f}\n")
        file.write(f"F1 Score:  {metrics['f1_score']:.4f}\n")
        file.write(f"ROC AUC:   {metrics['roc_auc']:.4f}\n\n")

        file.write("Confusion Matrix:\n")
        file.write(str(metrics["confusion_matrix"]))
        file.write("\n\n")

        file.write("Classification Report:\n")
        file.write(metrics["classification_report"])

    print(f"Saved metrics to: {METRICS_OUTPUT_FILE}")


def save_predictions(original_df, test_indices, y_test, y_pred, y_proba):
    predictions = original_df.loc[test_indices].copy()

    predictions["actual_label"] = y_test.values
    predictions["predicted_label"] = y_pred
    predictions["predicted_threat_probability"] = y_proba

    output_columns = [
        "event_id",
        "timestamp",
        "log_type",
        "event_type",
        "user_id",
        "user_role",
        "source_ip",
        "country",
        "attack_type",
        "event_risk_score",
        "actual_label",
        "predicted_label",
        "predicted_threat_probability",
    ]

    output_columns = [col for col in output_columns if col in predictions.columns]

    predictions[output_columns].to_csv(PREDICTIONS_OUTPUT_FILE, index=False)

    print(f"Saved predictions to: {PREDICTIONS_OUTPUT_FILE}")


def save_feature_importance(model):
    importance_df = pd.DataFrame(
        {
            "feature": FEATURE_COLUMNS,
            "importance": model.feature_importances_,
        }
    ).sort_values(by="importance", ascending=False)

    output_file = REPORT_DIR / "event_model_feature_importance.csv"
    importance_df.to_csv(output_file, index=False)

    print(f"Saved feature importance to: {output_file}")


def main():
    original_df, X, y = load_dataset()

    print(f"Loaded event feature dataset with {len(original_df)} rows")
    print(f"Malicious events: {y.sum()}")
    print(f"Benign events: {len(y) - y.sum()}")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y,
    )

    model = train_model(X_train, y_train)

    metrics, y_pred, y_proba = evaluate_model(model, X_test, y_test)

    print("\nModel Evaluation")
    print("================")
    print(f"Accuracy:  {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall:    {metrics['recall']:.4f}")
    print(f"F1 Score:  {metrics['f1_score']:.4f}")
    print(f"ROC AUC:   {metrics['roc_auc']:.4f}")

    joblib.dump(model, MODEL_OUTPUT_FILE)
    print(f"\nSaved model to: {MODEL_OUTPUT_FILE}")

    save_metrics(metrics)
    save_predictions(original_df, X_test.index, y_test, y_pred, y_proba)
    save_feature_importance(model)


if __name__ == "__main__":
    main()