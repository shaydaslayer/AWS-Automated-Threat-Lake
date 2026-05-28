from pathlib import Path
import re

import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[2]
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = REPORT_DIR / "model_comparison_report.csv"
README_SUMMARY_FILE = REPORT_DIR / "model_comparison_summary.md"


MODEL_REPORTS = [
    {
        "model_name": "event_threat_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "event",
        "model_group": "rule_assisted",
        "metrics_file": REPORT_DIR / "event_model_metrics.txt",
    },
    {
        "model_name": "user_risk_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "user",
        "model_group": "rule_assisted",
        "metrics_file": REPORT_DIR / "user_model_metrics.txt",
    },
    {
        "model_name": "ip_risk_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "source_ip",
        "model_group": "rule_assisted",
        "metrics_file": REPORT_DIR / "ip_model_metrics.txt",
    },
    {
        "model_name": "device_risk_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "device",
        "model_group": "rule_assisted",
        "metrics_file": REPORT_DIR / "device_model_metrics.txt",
    },
    {
        "model_name": "department_risk_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "department",
        "model_group": "rule_assisted",
        "metrics_file": REPORT_DIR / "department_model_metrics.txt",
    },
    {
        "model_name": "device_profile_risk_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "device_profile",
        "model_group": "rule_assisted",
        "metrics_file": REPORT_DIR / "device_profile_model_metrics.txt",
    },
    {
        "model_name": "event_behavior_only_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "event",
        "model_group": "behavior_only",
        "metrics_file": REPORT_DIR / "event_behavior_only_metrics.txt",
    },
    {
        "model_name": "user_behavior_only_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "user",
        "model_group": "behavior_only",
        "metrics_file": REPORT_DIR / "user_behavior_only_metrics.txt",
    },
    {
        "model_name": "ip_behavior_only_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "source_ip",
        "model_group": "behavior_only",
        "metrics_file": REPORT_DIR / "ip_behavior_only_metrics.txt",
    },
    {
        "model_name": "device_behavior_only_model",
        "dataset": "synthetic_enterprise_security_logs",
        "level": "device",
        "model_group": "behavior_only",
        "metrics_file": REPORT_DIR / "device_behavior_only_metrics.txt",
    },
    {
        "model_name": "cicids2017_network_intrusion_model",
        "dataset": "CICIDS2017",
        "level": "network_flow",
        "model_group": "benchmark",
        "metrics_file": REPORT_DIR / "cicids2017_model_metrics.txt",
    },
]


def extract_metric(text, metric_name):
    pattern = rf"{metric_name}:\s+([0-9.]+|Not available)"
    match = re.search(pattern, text, re.IGNORECASE)

    if not match:
        return None

    value = match.group(1)

    if value.lower() == "not available":
        return None

    return float(value)


def parse_metrics_file(report_config):
    metrics_file = report_config["metrics_file"]

    base_result = {
        "model_name": report_config["model_name"],
        "dataset": report_config["dataset"],
        "level": report_config["level"],
        "model_group": report_config.get("model_group", "unknown"),
        "metrics_file": str(metrics_file),
        "status": "missing",
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "roc_auc": None,
    }

    if not metrics_file.exists():
        return base_result

    text = metrics_file.read_text(encoding="utf-8")

    base_result["status"] = "available"
    base_result["accuracy"] = extract_metric(text, "Accuracy")
    base_result["precision"] = extract_metric(text, "Precision")
    base_result["recall"] = extract_metric(text, "Recall")
    base_result["f1_score"] = extract_metric(text, "F1 Score")
    base_result["roc_auc"] = extract_metric(text, "ROC AUC")

    return base_result


def build_comparison_report():
    rows = []

    for report_config in MODEL_REPORTS:
        rows.append(parse_metrics_file(report_config))

    comparison_df = pd.DataFrame(rows)
    comparison_df.to_csv(OUTPUT_FILE, index=False)

    return comparison_df


def build_markdown_table(df, display_columns):
    """
    Uses pandas.to_markdown when tabulate is installed.
    Falls back to a simple markdown table if tabulate is missing.
    """

    try:
        return df[display_columns].to_markdown(index=False)
    except ImportError:
        table_df = df[display_columns].copy()

        headers = list(table_df.columns)
        lines = []

        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join(["---"] * len(headers)) + " |")

        for _, row in table_df.iterrows():
            values = []

            for col in headers:
                value = row[col]

                if pd.isna(value):
                    values.append("")
                elif isinstance(value, float):
                    values.append(f"{value:.4f}")
                else:
                    values.append(str(value))

            lines.append("| " + " | ".join(values) + " |")

        return "\n".join(lines)


def build_group_summary(file, available_df, model_group):
    group_df = available_df[available_df["model_group"] == model_group].copy()

    if group_df.empty:
        return

    title = model_group.replace("_", " ").title()

    file.write(f"## {title} Models\n\n")

    display_columns = [
        "model_name",
        "dataset",
        "level",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "roc_auc",
    ]

    file.write(build_markdown_table(group_df, display_columns))
    file.write("\n\n")


def build_markdown_summary(comparison_df):
    available = comparison_df[comparison_df["status"] == "available"].copy()

    with open(README_SUMMARY_FILE, "w", encoding="utf-8") as file:
        file.write("# Model Comparison Summary\n\n")

        file.write(
            "This report compares the threat detection models trained across "
            "synthetic enterprise security logs and the CICIDS2017 benchmark dataset.\n\n"
        )

        if available.empty:
            file.write("No model metric files were available when this report was generated.\n")
            return

        display_columns = [
            "model_name",
            "dataset",
            "level",
            "model_group",
            "accuracy",
            "precision",
            "recall",
            "f1_score",
            "roc_auc",
        ]

        file.write("## Full Model Comparison\n\n")
        file.write(build_markdown_table(available, display_columns))
        file.write("\n\n")

        build_group_summary(file, available, "rule_assisted")
        build_group_summary(file, available, "behavior_only")
        build_group_summary(file, available, "benchmark")

        best_f1 = (
            available.dropna(subset=["f1_score"])
            .sort_values(by="f1_score", ascending=False)
            .head(1)
        )

        best_recall = (
            available.dropna(subset=["recall"])
            .sort_values(by="recall", ascending=False)
            .head(1)
        )

        best_behavior_only = (
            available[
                (available["model_group"] == "behavior_only")
                & (available["f1_score"].notna())
            ]
            .sort_values(by="f1_score", ascending=False)
            .head(1)
        )

        best_rule_assisted = (
            available[
                (available["model_group"] == "rule_assisted")
                & (available["f1_score"].notna())
            ]
            .sort_values(by="f1_score", ascending=False)
            .head(1)
        )

        file.write("## Best Overall F1 Model\n\n")

        if not best_f1.empty:
            row = best_f1.iloc[0]
            file.write(
                f"The strongest model by F1 score was `{row['model_name']}` "
                f"at the `{row['level']}` level with an F1 score of "
                f"{row['f1_score']:.4f}.\n\n"
            )
        else:
            file.write("No available F1 scores were found.\n\n")

        file.write("## Best Overall Recall Model\n\n")

        if not best_recall.empty:
            row = best_recall.iloc[0]
            file.write(
                f"The strongest model by recall was `{row['model_name']}` "
                f"at the `{row['level']}` level with a recall score of "
                f"{row['recall']:.4f}.\n\n"
            )
        else:
            file.write("No available recall scores were found.\n\n")

        file.write("## Best Behavior-Only Model\n\n")

        if not best_behavior_only.empty:
            row = best_behavior_only.iloc[0]
            file.write(
                f"The strongest behavior-only model by F1 score was "
                f"`{row['model_name']}` at the `{row['level']}` level "
                f"with an F1 score of {row['f1_score']:.4f}.\n\n"
            )
        else:
            file.write(
                "No behavior-only model scores were available. This may happen if the "
                "behavior-only training step has not been run yet.\n\n"
            )

        file.write("## Best Rule-Assisted Model\n\n")

        if not best_rule_assisted.empty:
            row = best_rule_assisted.iloc[0]
            file.write(
                f"The strongest rule-assisted model by F1 score was "
                f"`{row['model_name']}` at the `{row['level']}` level "
                f"with an F1 score of {row['f1_score']:.4f}.\n\n"
            )
        else:
            file.write("No rule-assisted model scores were available.\n\n")

        file.write("## Interpretation\n\n")

        file.write(
            "The rule-assisted models include engineered risk-score features such as "
            "`event_risk_score`, `user_risk_score`, `ip_risk_score`, and similar "
            "aggregated risk fields. These models are useful because they simulate a "
            "security platform that combines rule-based detection with machine learning, "
            "but their performance can be inflated because the model receives highly "
            "informative handcrafted scores.\n\n"
        )

        file.write(
            "The behavior-only models remove the most obvious rule-score features and "
            "instead rely on behavioral indicators such as failed logins, unique IPs, "
            "after-hours activity, suspicious countries, suspicious ports, API activity, "
            "MFA usage, and network traffic volume. These models are more useful for "
            "evaluating whether raw behavior patterns are predictive without directly "
            "feeding the model a precomputed risk score.\n\n"
        )

        file.write(
            "The CICIDS2017 model is treated as a benchmark network-intrusion model. "
            "It uses real labeled network-flow data and provides an external validation "
            "track separate from the synthetic enterprise SOC simulation.\n\n"
        )

        file.write(
            "Overall, event-level models are useful for detecting suspicious individual "
            "logs, while entity-level models are useful for ranking risky users, source "
            "IPs, and devices across the simulated enterprise environment. Differences "
            "between rule-assisted and behavior-only performance should be interpreted "
            "carefully because the synthetic data intentionally contains clear attack "
            "patterns for pipeline development and testing.\n"
        )


def main():
    comparison_df = build_comparison_report()
    build_markdown_summary(comparison_df)

    print("Saved model comparison report:")
    print(OUTPUT_FILE)

    print("\nSaved markdown summary:")
    print(README_SUMMARY_FILE)

    print("\nModel comparison preview:")
    print(comparison_df)


if __name__ == "__main__":
    main()