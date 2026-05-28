# AWS Automated Threat Lake

## Overview

AWS Automated Threat Lake is a cybersecurity data science project that simulates how a security operations team could collect logs, detect suspicious activity, and train machine learning models for threat detection.
The project currently runs locally, but it is designed so the same pipeline can later be moved into AWS using services such as S3, Kinesis, Lambda, Firehose, Glue, EMR, Redshift, IAM, and CloudWatch.

## What This Project Does

The project builds a local threat detection pipeline that:

- generates synthetic enterprise security logs
- detects suspicious activity with rule-based logic
- creates machine learning feature tables
- trains threat detection models
- validates network intrusion detection with CICIDS2017
- produces a consolidated model comparison report

The synthetic data is used to model a full enterprise security environment. CICIDS2017 is used as a real benchmark dataset for network-flow intrusion detection.

## Data Sources

### Synthetic Enterprise Logs

The synthetic generator creates authentication logs, network connection logs, and cloud/API activity. It also simulates users, admins, devices, departments, operating systems, normal behavior, benign false positives, and attack campaigns.

The simulated attacks include brute force attempts, port scans, impossible travel, data exfiltration, and suspicious IAM activity.

### CICIDS2017

CICIDS2017 is used as an external benchmark dataset for network intrusion detection. The project uses the `MachineLearningCSV` files and normalizes them into a cleaned network-flow dataset.

CICIDS2017 files should be placed in:

```text
data/external/cicids2017/
```

The cleaned dataset is written to:

```text
data/sample_processed/cicids2017_network_flows.csv
```

## Project Structure

```text
aws-automated-threat-lake/
│
├── data/
│   ├── external/
│   ├── sample_raw/
│   ├── sample_processed/
│   └── sample_curated/
│
├── docs/
│   ├── project_scope.md
│   └── limitations_and_validation.md
│
├── models/
├── reports/
│
├── src/
│   ├── detection/
│   ├── features/
│   ├── generators/
│   ├── ingestion/
│   ├── ml/
│   └── reporting/
│
├── run_local_pipeline.py
├── requirements.txt
└── README.md
```

## Main Pipeline

The full local pipeline is:

```text
Synthetic log generation
        ↓
Rule-based threat detection
        ↓
Feature engineering
        ↓
CICIDS2017 ingestion
        ↓
Machine learning models
        ↓
Model comparison report
```

The main entry point is:

```bash
python run_local_pipeline.py
```

## Machine Learning Approach

The project trains three groups of models:

**Rule-assisted models** use engineered risk features which represent a practical security workflow where rules and machine learning work together.

**Behavior-only models** remove the obvious risk-score columns and rely more directly on activity patterns.

**Benchmark models** use CICIDS2017 network-flow data to test intrusion detection performance on a real labeled dataset.

## Current Results

The model comparison report is generated at:

```text
reports/model_comparison_summary.md
reports/model_comparison_report.csv
```

Current F1 scores:

| Model | Dataset | Level | Group | F1 Score |
|------|---------|-------|-------|----------|
| event_threat_model | synthetic logs | event | rule-assisted | 0.9930 |
| user_risk_model | synthetic logs | user | rule-assisted | 0.6667 |
| ip_risk_model | synthetic logs | source IP | rule-assisted | 0.8936 |
| device_risk_model | synthetic logs | device | rule-assisted | 1.0000 |
| event_behavior_only_model | synthetic logs | event | behavior-only | 0.9942 |
| user_behavior_only_model | synthetic logs | user | behavior-only | 0.6667 |
| ip_behavior_only_model | synthetic logs | source IP | behavior-only | 0.9762 |
| device_behavior_only_model | synthetic logs | device | behavior-only | 1.0000 |
| cicids2017_network_intrusion_model | CICIDS2017 | network flow | benchmark | 0.9948 |

These results should be interpreted carefully as the synthetic data contains clear attack patterns, so some models perform extremely well. The user-level models are more realistic because suspicious activity can be mixed with normal user behavior. CICIDS2017 provides a separate benchmark validation track.

For a fuller discussion, see:

```text
docs/limitations_and_validation.md
```

## Setup

Create/sactivate a virtual environment:

```bash
python -m venv .venv
.venv\Scripts\activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Current dependencies:

```text
faker
pandas
python-dateutil
scikit-learn
joblib
tabulate
pyarrow
boto3
```

## Running the Project

Run the full local pipeline:

```bash
python run_local_pipeline.py
```

Or run individual steps:

```bash
python src/generators/security_log_generator.py
python src/detection/local_threat_detector.py
python src/features/build_features.py
python src/ingestion/ingest_cicids2017.py
python src/ml/train_event_model.py
python src/ml/train_entity_models.py
python src/ml/train_behavior_only_models.py
python src/ml/train_cicids2017_model.py
python src/reporting/build_model_comparison_report.py
```

## Key Outputs

```text
data/sample_raw/security_events.jsonl
data/sample_curated/threat_alerts.jsonl
data/sample_processed/event_features.csv
data/sample_processed/user_risk_features.csv
data/sample_processed/ip_risk_features.csv
data/sample_processed/device_risk_features.csv
data/sample_processed/cicids2017_network_flows.csv
reports/model_comparison_summary.md
reports/model_comparison_report.csv
models/*.joblib
```

## AWS Implementation

The project has an AWS deployment layer that extends the local pipeline into a cloud-based threat lake.

Current AWS components include:

- a private S3 threat lake for raw, processed, and curated datasets
- Glue crawlers and Data Catalog tables for S3 datasets
- Athena validation queries for SQL-based security analysis
- Firehose delivery for streaming logs into S3
- Kinesis Data Streams for real-time event ingestion
- Lambda detection for streaming threat alerts
- EMR Serverless for Spark-based feature aggregation

Redshift Serverless was explored as a warehouse layer, but it was paused because the namespace and workgroup remained in a long `MODIFYING` state. Athena is currently used as the active SQL analytics layer.

For detailed AWS setup steps, service roles, crawlers, architecture notes, and validation queries, see:

```text
docs/aws_deployment_steps.md
```

## Project Status

Current work completed:

- synthetic enterprise log generation
- rule-based local threat detection
- feature engineering tables
- CICIDS2017 ingestion
- rule-assisted models
- behavior-only models
- CICIDS2017 benchmark model
- consolidated model comparison report
- limitations and validation documentation
- private S3 threat lake setup
- Glue Data Catalog crawlers
- Athena SQL validation
- Firehose streaming delivery
- Kinesis and Lambda real-time detection
- EMR Serverless Spark aggregation
- AWS deployment documentation

## Future Work

Future improvements include converting CSV datasets to Parquet, adding Terraform infrastructure as code, improving CloudWatch monitoring, creating QuickSight dashboards, adding automated cleanup scripts, and revisiting Redshift Serverless once the namespace/workgroup issue is resolved.

## Large File Note

CICIDS2017 files and generated outputs should not be committed to GitHub.

Recommended `.gitignore` entries:

```text
data/external/
data/sample_raw/
data/sample_processed/
data/sample_curated/
models/
reports/
*.joblib
*.csv
*.jsonl
```

To reproduce outputs, download CICIDS2017 separately and run:

```bash
python run_local_pipeline.py
```
