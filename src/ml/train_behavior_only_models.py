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

PROCESSED_DIR = BASE_DIR / "data" / "sample_processed"

MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


MODEL_CONFIGS = {
    "event_behavior_only": {
        "input_file": PROCESSED_DIR / "event_features.csv",
        "target_column": "label",
        "id_columns": ["event_id", "timestamp", "event_type", "user_id", "source_ip", "attack_type"],
        "model_file": MODEL_DIR / "event_behavior_only_model.joblib",
        "predictions_file": REPORT_DIR / "event_behavior_only_predictions.csv",
        "metrics_file": REPORT_DIR / "event_behavior_only_metrics.txt",
        "importance_file": REPORT_DIR / "event_behavior_only_feature_importance.csv",
        "features": [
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
            "is_after_hours",
            "bytes_out",
            "bytes_in",
            "hour",
        ],
    },
    "user_behavior_only": {
        "input_file": PROCESSED_DIR / "user_risk_features.csv",
        "target_column": "label",
        "id_columns": ["user_id", "user_role", "department"],
        "model_file": MODEL_DIR / "user_behavior_only_model.joblib",
        "predictions_file": REPORT_DIR / "user_behavior_only_predictions.csv",
        "metrics_file": REPORT_DIR / "user_behavior_only_metrics.txt",
        "importance_file": REPORT_DIR / "user_behavior_only_feature_importance.csv",
        "features": [
            "total_events",
            "failed_logins",
            "successful_logins",
            "network_events",
            "api_calls",
            "after_hours_events",
            "unique_source_ips",
            "unique_devices",
            "unique_countries",
            "suspicious_country_events",
            "suspicious_port_events",
            "suspicious_api_actions",
            "admin_actions_without_mfa",
            "high_outbound_traffic_events",
            "total_bytes_out",
            "avg_bytes_out",
            "failed_login_rate",
            "suspicious_country_rate",
            "api_call_rate",
            "network_event_rate",
            "after_hours_rate",
        ],
    },
    "ip_behavior_only": {
        "input_file": PROCESSED_DIR / "ip_risk_features.csv",
        "target_column": "label",
        "id_columns": ["source_ip"],
        "model_file": MODEL_DIR / "ip_behavior_only_model.joblib",
        "predictions_file": REPORT_DIR / "ip_behavior_only_predictions.csv",
        "metrics_file": REPORT_DIR / "ip_behavior_only_metrics.txt",
        "importance_file": REPORT_DIR / "ip_behavior_only_feature_importance.csv",
        "features": [
            "total_events",
            "unique_users",
            "unique_devices",
            "unique_countries",
            "failed_logins",
            "successful_logins",
            "network_events",
            "api_calls",
            "after_hours_events",
            "suspicious_country_events",
            "suspicious_port_events",
            "suspicious_api_actions",
            "high_outbound_traffic_events",
            "total_bytes_out",
            "avg_bytes_out",
            "failed_login_rate",
        ],
    },
    "device_behavior_only": {
        "input_file": PROCESSED_DIR / "device_risk_features.csv",
        "target_column": "label",
        "id_columns": ["device_id", "device_type", "device_os"],
        "model_file": MODEL_DIR / "device_behavior_only_model.joblib",
        "predictions_file": REPORT_DIR / "device_behavior_only_predictions.csv",
        "metrics_file": REPORT_DIR / "device_behavior_only_metrics.txt",
        "importance_file": REPORT_DIR / "device_behavior_only_feature_importance.csv",
        "features": [
            "total_events",
            "unique_users",
            "unique_source_ips",
            "unique_countries",
            "failed_logins",
            "successful_logins",
            "network_events",
            "api_calls",
            "after_hours_events",
            "suspicious_country_events",
            "suspicious_port_events",
            "suspicious_api_actions",
            "admin_actions_without_mfa",
            "high_outbound_traffic_events",
            "total_bytes_out",
            "avg_bytes_out",
        ],
    },
}


def safe_split(X, y):
    if len(y) < 8 or y.nunique() < 2 or y.value_counts().min() < 2:
        return X, X, y, y

    return train_test_split(
        X,
        y,
        test_size=0.30,
        random_state=42,
        stratify=y,
    )


def train_model(X_train, y_train):
    model = RandomForestClassifier(
        n_estimators=250,
        max_depth=8,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1,
    )

    model.fit(X_train, y_train)

    return model


def evaluate_model(model, X_test, y_test):
    y_pred = model.predict(X_test)

    if hasattr(model, "predict_proba") and len(model.classes_) == 2:
        y_proba = model.predict_proba(X_test)[:, 1]
    else:
        y_proba = y_pred

    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1_score": f1_score(y_test, y_pred, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, y_pred),
        "classification_report": classification_report(y_test, y_pred, zero_division=0),
    }

    try:
        metrics["roc_auc"] = roc_auc_score(y_test, y_proba)
    except ValueError:
        metrics["roc_auc"] = None

    return metrics, y_pred, y_proba


def save_metrics(model_name, metrics, metrics_file, row_count, positive_count, negative_count):
    with open(metrics_file, "w", encoding="utf-8") as file:
        file.write(f"{model_name} Metrics\n")
        file.write("=" * 55)
        file.write("\n\n")

        file.write("Model type: behavior_only\n")
        file.write(f"Rows used: {row_count}\n")
        file.write(f"Positive labels: {positive_count}\n")
        file.write(f"Negative labels: {negative_count}\n\n")

        file.write(f"Accuracy:  {metrics['accuracy']:.4f}\n")
        file.write(f"Precision: {metrics['precision']:.4f}\n")
        file.write(f"Recall:    {metrics['recall']:.4f}\n")
        file.write(f"F1 Score:  {metrics['f1_score']:.4f}\n")

        if metrics["roc_auc"] is not None:
            file.write(f"ROC AUC:   {metrics['roc_auc']:.4f}\n")
        else:
            file.write("ROC AUC:   Not available\n")

        file.write("\nConfusion Matrix:\n")
        file.write(str(metrics["confusion_matrix"]))
        file.write("\n\n")

        file.write("Classification Report:\n")
        file.write(metrics["classification_report"])


def save_predictions(df, test_indices, config, y_test, y_pred, y_proba):
    predictions = df.loc[test_indices].copy()

    predictions["actual_label"] = y_test.values
    predictions["predicted_label"] = y_pred
    predictions["predicted_threat_probability"] = y_proba

    output_columns = []

    for col in config["id_columns"]:
        if col in predictions.columns:
            output_columns.append(col)

    for col in [
        config["target_column"],
        "actual_label",
        "predicted_label",
        "predicted_threat_probability",
    ]:
        if col in predictions.columns:
            output_columns.append(col)

    predictions[output_columns].to_csv(config["predictions_file"], index=False)


def save_feature_importance(model, feature_columns, importance_file):
    importance_df = pd.DataFrame(
        {
            "feature": feature_columns,
            "importance": model.feature_importances_,
        }
    ).sort_values(by="importance", ascending=False)

    importance_df.to_csv(importance_file, index=False)


def train_behavior_model(model_name, config):
    df = pd.read_csv(config["input_file"])

    missing_features = [col for col in config["features"] if col not in df.columns]

    if missing_features:
        raise ValueError(f"{model_name} missing features: {missing_features}")

    target_column = config["target_column"]

    if target_column not in df.columns:
        raise ValueError(f"{model_name} missing target column: {target_column}")

    X = df[config["features"]].apply(pd.to_numeric, errors="coerce").fillna(0)
    y = df[target_column].astype(int)

    print(f"\nTraining behavior-only model: {model_name}")
    print("=" * 55)
    print(f"Rows: {len(df)}")
    print(f"Positive labels: {y.sum()}")
    print(f"Negative labels: {len(y) - y.sum()}")

    if y.nunique() < 2:
        print(f"Skipping {model_name}; only one target class present.")
        return {
            "model_name": model_name,
            "model_group": "behavior_only",
            "status": "skipped_one_class",
            "rows": len(df),
            "positive_labels": int(y.sum()),
            "negative_labels": int(len(y) - y.sum()),
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "roc_auc": None,
        }

    X_train, X_test, y_train, y_test = safe_split(X, y)

    model = train_model(X_train, y_train)
    metrics, y_pred, y_proba = evaluate_model(model, X_test, y_test)

    joblib.dump(model, config["model_file"])

    save_metrics(
        model_name=model_name,
        metrics=metrics,
        metrics_file=config["metrics_file"],
        row_count=len(df),
        positive_count=int(y.sum()),
        negative_count=int(len(y) - y.sum()),
    )

    save_predictions(df, X_test.index, config, y_test, y_pred, y_proba)
    save_feature_importance(model, config["features"], config["importance_file"])

    print(f"Accuracy:  {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall:    {metrics['recall']:.4f}")
    print(f"F1 Score:  {metrics['f1_score']:.4f}")

    if metrics["roc_auc"] is not None:
        print(f"ROC AUC:   {metrics['roc_auc']:.4f}")

    print(f"Saved model:       {config['model_file']}")
    print(f"Saved metrics:     {config['metrics_file']}")
    print(f"Saved predictions: {config['predictions_file']}")

    return {
        "model_name": model_name,
        "model_group": "behavior_only",
        "status": "trained",
        "rows": len(df),
        "positive_labels": int(y.sum()),
        "negative_labels": int(len(y) - y.sum()),
        "accuracy": metrics["accuracy"],
        "precision": metrics["precision"],
        "recall": metrics["recall"],
        "f1_score": metrics["f1_score"],
        "roc_auc": metrics["roc_auc"],
    }


def main():
    results = []

    for model_name, config in MODEL_CONFIGS.items():
        result = train_behavior_model(model_name, config)
        results.append(result)

    output_file = REPORT_DIR / "behavior_only_model_comparison.csv"
    pd.DataFrame(results).to_csv(output_file, index=False)

    print("\nSaved behavior-only model comparison:")
    print(output_file)


if __name__ == "__main__":
    main()