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

INPUT_FILE = BASE_DIR / "data" / "sample_processed" / "cicids2017_network_flows.csv"

MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

MODEL_OUTPUT_FILE = MODEL_DIR / "cicids2017_network_intrusion_model.joblib"
PREDICTIONS_OUTPUT_FILE = REPORT_DIR / "cicids2017_model_predictions.csv"
METRICS_OUTPUT_FILE = REPORT_DIR / "cicids2017_model_metrics.txt"
FEATURE_IMPORTANCE_FILE = REPORT_DIR / "cicids2017_model_feature_importance.csv"


NON_FEATURE_COLUMNS = {
    "dataset_source",
    "source_file",
    "log_type",
    "attack_type",
    "binary_label",
}


def load_dataset():
    df = pd.read_csv(INPUT_FILE)

    if "binary_label" not in df.columns:
        raise ValueError("Missing target column: binary_label")

    feature_columns = [
        col for col in df.columns
        if col not in NON_FEATURE_COLUMNS
    ]

    X = df[feature_columns].copy()
    y = df["binary_label"].astype(int)

    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.fillna(X.median(numeric_only=True))

    return df, X, y, feature_columns


def train_model(X_train, y_train):
    model = RandomForestClassifier(
        n_estimators=250,
        max_depth=12,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1,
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


def save_metrics(metrics, row_count, malicious_count, benign_count):
    with open(METRICS_OUTPUT_FILE, "w", encoding="utf-8") as file:
        file.write("CICIDS2017 Network Intrusion Detection Model Metrics\n")
        file.write("====================================================\n\n")

        file.write(f"Rows used:          {row_count}\n")
        file.write(f"Benign rows:        {benign_count}\n")
        file.write(f"Malicious rows:     {malicious_count}\n\n")

        file.write(f"Accuracy:           {metrics['accuracy']:.4f}\n")
        file.write(f"Precision:          {metrics['precision']:.4f}\n")
        file.write(f"Recall:             {metrics['recall']:.4f}\n")
        file.write(f"F1 Score:           {metrics['f1_score']:.4f}\n")
        file.write(f"ROC AUC:            {metrics['roc_auc']:.4f}\n\n")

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
        "dataset_source",
        "source_file",
        "log_type",
        "destination_port",
        "attack_type",
        "binary_label",
        "actual_label",
        "predicted_label",
        "predicted_threat_probability",
    ]

    output_columns = [col for col in output_columns if col in predictions.columns]

    predictions[output_columns].to_csv(PREDICTIONS_OUTPUT_FILE, index=False)

    print(f"Saved predictions to: {PREDICTIONS_OUTPUT_FILE}")


def save_feature_importance(model, feature_columns):
    importance_df = pd.DataFrame(
        {
            "feature": feature_columns,
            "importance": model.feature_importances_,
        }
    ).sort_values(by="importance", ascending=False)

    importance_df.to_csv(FEATURE_IMPORTANCE_FILE, index=False)

    print(f"Saved feature importance to: {FEATURE_IMPORTANCE_FILE}")


def main():
    original_df, X, y, feature_columns = load_dataset()

    print(f"Loaded CICIDS2017 dataset with {len(original_df)} rows")
    print(f"Features used: {len(feature_columns)}")
    print(f"Malicious flows: {y.sum()}")
    print(f"Benign flows: {len(y) - y.sum()}")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y,
    )

    model = train_model(X_train, y_train)
    metrics, y_pred, y_proba = evaluate_model(model, X_test, y_test)

    print("\nCICIDS2017 Model Evaluation")
    print("===========================")
    print(f"Accuracy:  {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall:    {metrics['recall']:.4f}")
    print(f"F1 Score:  {metrics['f1_score']:.4f}")
    print(f"ROC AUC:   {metrics['roc_auc']:.4f}")

    joblib.dump(model, MODEL_OUTPUT_FILE)

    print(f"\nSaved model to: {MODEL_OUTPUT_FILE}")

    save_metrics(
        metrics=metrics,
        row_count=len(original_df),
        malicious_count=int(y.sum()),
        benign_count=int(len(y) - y.sum()),
    )

    save_predictions(
        original_df=original_df,
        test_indices=X_test.index,
        y_test=y_test,
        y_pred=y_pred,
        y_proba=y_proba,
    )

    save_feature_importance(model, feature_columns)


if __name__ == "__main__":
    main()