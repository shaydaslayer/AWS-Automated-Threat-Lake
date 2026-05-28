# AWS Automated Threat Lake

## Overview

AWS Automated Threat Lake is a cybersecurity data science and cloud engineering project. It builds a threat detection pipeline that starts with log generation and ends with AWS-based analytics. The project has two layers. The first layer is a local data science pipeline for building and testing the detection logic. The second layer moves the workflow into AWS using a private S3 threat lake, Glue, Athena, Firehose, Kinesis, Lambda, and EMR Serverless.

## What This Project Does

The local pipeline creates the core threat detection workflow. It generates synthetic enterprise logs, converts them into feature tables, trains several models, and compares the results. Then the AWS pipeline turns that workflow into a cloud-based threat lake. S3 stores the data, Glue catalogs it, and Athena is used for SQL analysis. Streaming data is handled with Firehose and Kinesis. Lambda detects risky streaming events, and EMR Serverless runs a Spark aggregation job over the S3 data.

## Data Sources

### Synthetic Enterprise Logs

The synthetic generator creates a realistic mix of enterprise security activity. Some events look like normal employee behavior, while others represent suspicious authentication, network, or cloud API activity. The attack scenarios are based on common SOC use cases. They include brute force login behavior, impossible travel, port scanning, data exfiltration, and suspicious IAM activity.

### CICIDS2017

CICIDS2017 is used as an external benchmark for network intrusion detection. The project uses the `MachineLearningCSV` files and normalizes them into a cleaned network-flow dataset.

Place the CICIDS2017 files here:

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
│   ├── aws_deployment_steps.md
│   ├── limitations_and_validation.md
│   └── project_scope.md
│
├── infra/
│   └── iam/
│
├── models/
├── reports/
├── sql/
│
├── src/
│   ├── aws_utils/
│   ├── detection/
│   ├── emr_jobs/
│   ├── features/
│   ├── generators/
│   ├── ingestion/
│   ├── lambda_functions/
│   ├── ml/
│   └── reporting/
│
├── run_local_pipeline.py
├── requirements.txt
└── README.md
```

## Local Pipeline

The local pipeline is the reproducible data science foundation for the project.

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

Run the full local pipeline with:

```bash
python run_local_pipeline.py
```

## AWS Architecture

The AWS layer adds cloud storage, streaming ingestion, real-time detection, cataloging, SQL validation, and Spark processing.

```text
Batch analytics:
local outputs → S3 → Glue → Athena
```

```text
Streaming delivery:
producer → Firehose → S3
```

```text
Real-time detection:
producer → Kinesis → Lambda → S3 alerts → Glue → Athena
```

```text
Spark processing:
S3 event features → EMR Serverless → S3 curated output → Glue → Athena
```

Redshift Serverless was explored as a warehouse layer. It was paused because the namespace and workgroup stayed in a long `MODIFYING` state. For this version, Athena is the active SQL analytics layer.

For the full AWS walkthrough, see:

```text
docs/aws_deployment_steps.md
```

## Machine Learning Approach

The project trains three model groups.

**Rule-assisted models** use engineered risk features. This represents a practical workflow where rules and machine learning support each other.

**Behavior-only models** remove the obvious risk-score columns. These models rely more directly on activity patterns.

**Benchmark models** use CICIDS2017 network-flow data. This gives the project a real labeled intrusion-detection benchmark.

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

The synthetic dataset contains clear attack patterns, so some models perform extremely well. The user-level models are more realistic because suspicious behavior can be mixed with normal user behavior. CICIDS2017 provides a separate benchmark validation track.

For a fuller discussion, see:

```text
docs/limitations_and_validation.md
```

## Setup

Create and activate a virtual environment:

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

## Running the Project Locally

Run the full local pipeline:

```bash
python run_local_pipeline.py
```

Individual scripts can also be run from the `src/` folder. The main pipeline script is the easiest way to reproduce the local outputs.

## AWS Project Files

The AWS work is organized into separate scripts and documentation.

```text
src/aws_utils/upload_to_s3.py
src/aws_utils/stream_to_firehose.py
src/aws_utils/stream_to_kinesis.py
src/lambda_functions/lambda_function.py
src/emr_jobs/department_hourly_risk_summary.py
infra/iam/
sql/
docs/aws_deployment_steps.md
```

The AWS deployment is not run by `run_local_pipeline.py`. It depends on AWS resources like buckets, IAM roles, crawlers, streams, Lambda configuration, Firehose delivery streams, and EMR Serverless applications.

## Key Outputs

Important local outputs include:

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

Important AWS outputs include S3 raw logs, streaming logs from Firehose, Lambda-generated streaming alerts, Glue tables, Athena query results, and the EMR Serverless department-hour risk summary.

## Project Status

Completed work includes the local threat detection pipeline, model training, benchmark validation, AWS S3 setup, Glue cataloging, Athena validation, Firehose delivery, Kinesis and Lambda real-time detection, and EMR Serverless Spark processing.

The deeper AWS setup notes are kept in:

```text
docs/aws_deployment_steps.md
```

## Future Work

Future improvements include converting CSV datasets to Parquet, adding Terraform infrastructure as code, improving CloudWatch monitoring, creating QuickSight dashboards, adding cleanup scripts, and revisiting Redshift Serverless once the namespace/workgroup issue is resolved.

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
lambda_realtime_detector.zip
*.joblib
*.csv
*.jsonl
*.zip
```

To reproduce outputs, download CICIDS2017 separately and run:

```bash
python run_local_pipeline.py
```
