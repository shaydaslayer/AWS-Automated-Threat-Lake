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


ENTITY_CONFIGS = {
    "user": {
        "input_file": PROCESSED_DIR / "user_risk_features.csv",
        "id_column": "user_id",
        "model_file": MODEL_DIR / "user_risk_model.joblib",
        "predictions_file": REPORT_DIR / "user_model_predictions.csv",
        "metrics_file": REPORT_DIR / "user_model_metrics.txt",
        "importance_file": REPORT_DIR / "user_model_feature_importance.csv",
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
            "max_event_risk_score",
            "avg_event_risk_score",
            "failed_login_rate",
            "suspicious_country_rate",
            "api_call_rate",
            "network_event_rate",
            "after_hours_rate",
            "suspicious_activity_count",
            "user_risk_score",
        ],
    },
    "ip": {
        "input_file": PROCESSED_DIR / "ip_risk_features.csv",
        "id_column": "source_ip",
        "model_file": MODEL_DIR / "ip_risk_model.joblib",
        "predictions_file": REPORT_DIR / "ip_model_predictions.csv",
        "metrics_file": REPORT_DIR / "ip_model_metrics.txt",
        "importance_file": REPORT_DIR / "ip_model_feature_importance.csv",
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
            "max_event_risk_score",
            "avg_event_risk_score",
            "failed_login_rate",
            "suspicious_activity_count",
            "ip_risk_score",
        ],
    },
    "device": {
        "input_file": PROCESSED_DIR / "device_risk_features.csv",
        "id_column": "device_id",
        "model_file": MODEL_DIR / "device_risk_model.joblib",
        "predictions_file": REPORT_DIR / "device_model_predictions.csv",
        "metrics_file": REPORT_DIR / "device_model_metrics.txt",
        "importance_file": REPORT_DIR / "device_model_feature_importance.csv",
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
            "max_event_risk_score",
            "avg_event_risk_score",
            "suspicious_activity_count",
            "device_risk_score",
        ],
    },
    "department": {
        "input_file": PROCESSED_DIR / "department_risk_features.csv",
        "id_column": "department",
        "model_file": MODEL_DIR / "department_risk_model.joblib",
        "predictions_file": REPORT_DIR / "department_model_predictions.csv",
        "metrics_file": REPORT_DIR / "department_model_metrics.txt",
        "importance_file": REPORT_DIR / "department_model_feature_importance.csv",
        "features": [
            "total_events",
            "unique_users",
            "unique_devices",
            "unique_source_ips",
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
            "avg_event_risk_score",
            "max_event_risk_score",
            "malicious_event_rate",
            "after_hours_rate",
            "department_risk_score",
        ],
    },
    "device_profile": {
        "input_file": PROCESSED_DIR / "device_profile_features.csv",
        "id_column": "device_type",
        "secondary_id_column": "device_os",
        "model_file": MODEL_DIR / "device_profile_risk_model.joblib",
        "predictions_file": REPORT_DIR / "device_profile_model_predictions.csv",
        "metrics_file": REPORT_DIR / "device_profile_model_metrics.txt",
        "importance_file": REPORT_DIR / "device_profile_model_feature_importance.csv",
        "features": [
            "total_events",
            "unique_devices",
            "unique_users",
            "unique_source_ips",
            "failed_logins",
            "network_events",
            "api_calls",
            "suspicious_country_events",
            "suspicious_port_events",
            "suspicious_api_actions",
            "high_outbound_traffic_events",
            "total_bytes_out",
            "avg_event_risk_score",
            "max_event_risk_score",
            "malicious_event_rate",
            "profile_risk_score",
        ],
    },
}


def safe_train_test_split(X, y):
    """
    Some entity tables are small. This avoids crashing when stratified splitting
    is not possible.
    """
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
        n_estimators=200,
        max_depth=6,
        random_state=42,
        class_weight="balanced",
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


def save_metrics(entity_name, metrics, metrics_file):
    with open(metrics_file, "w", encoding="utf-8") as file:
        file.write(f"{entity_name.title().replace('_', ' ')} Model Metrics\n")
        file.write("=" * 55)
        file.write("\n\n")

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

    ordered_columns = [
        config["id_column"],
        config.get("secondary_id_column"),
        "total_events",
        "suspicious_activity_count",
        "malicious_events",
        "malicious_event_rate",
        "label",
        "actual_label",
        "predicted_label",
        "predicted_threat_probability",
    ]

    ordered_columns = [
        col for col in ordered_columns
        if col is not None and col in predictions.columns
    ]

    predictions[ordered_columns].to_csv(config["predictions_file"], index=False)


def save_feature_importance(model, feature_columns, importance_file):
    importance_df = pd.DataFrame(
        {
            "feature": feature_columns,
            "importance": model.feature_importances_,
        }
    ).sort_values(by="importance", ascending=False)

    importance_df.to_csv(importance_file, index=False)


def train_entity_model(entity_name, config):
    df = pd.read_csv(config["input_file"])

    feature_columns = config["features"]
    missing_features = [col for col in feature_columns if col not in df.columns]

    if missing_features:
        raise ValueError(f"{entity_name} dataset is missing features: {missing_features}")

    if "label" not in df.columns:
        raise ValueError(f"{entity_name} dataset is missing label column")

    X = df[feature_columns].fillna(0)
    y = df["label"].astype(int)

    print(f"\nTraining {entity_name}-level model")
    print("=" * 45)
    print(f"Rows: {len(df)}")
    print(f"Positive labels: {y.sum()}")
    print(f"Negative labels: {len(y) - y.sum()}")

    if y.nunique() < 2:
        print(f"Skipping {entity_name} model because the dataset has only one class.")
        return {
            "model_name": entity_name,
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

    X_train, X_test, y_train, y_test = safe_train_test_split(X, y)

    model = train_model(X_train, y_train)
    metrics, y_pred, y_proba = evaluate_model(model, X_test, y_test)

    joblib.dump(model, config["model_file"])
    save_metrics(entity_name, metrics, config["metrics_file"])
    save_predictions(df, X_test.index, config, y_test, y_pred, y_proba)
    save_feature_importance(model, feature_columns, config["importance_file"])

    print(f"Accuracy:  {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall:    {metrics['recall']:.4f}")
    print(f"F1 Score:  {metrics['f1_score']:.4f}")

    if metrics["roc_auc"] is not None:
        print(f"ROC AUC:   {metrics['roc_auc']:.4f}")

    print(f"Saved model:       {config['model_file']}")
    print(f"Saved predictions: {config['predictions_file']}")
    print(f"Saved metrics:     {config['metrics_file']}")

    return {
        "model_name": entity_name,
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
    model_results = []

    for entity_name, config in ENTITY_CONFIGS.items():
        result = train_entity_model(entity_name, config)
        model_results.append(result)

    comparison_df = pd.DataFrame(model_results)
    comparison_file = REPORT_DIR / "entity_model_comparison.csv"
    comparison_df.to_csv(comparison_file, index=False)

    print("\nEntity Model Comparison")
    print("=" * 45)
    print(comparison_df)
    print(f"\nSaved entity comparison report to: {comparison_file}")


if __name__ == "__main__":
    main()