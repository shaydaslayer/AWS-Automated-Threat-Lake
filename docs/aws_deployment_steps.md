# AWS Deployment Steps

## Overview

This document describes the AWS deployment work for the AWS Automated Threat Lake project.

The local project first builds a complete cybersecurity analytics pipeline using synthetic enterprise security logs and the CICIDS2017 benchmark dataset. The AWS phase moves that local pipeline into cloud infrastructure by using Amazon S3 as the data lake foundation, AWS Glue as the metadata catalog, Athena for SQL validation, Firehose for streaming delivery, Kinesis and Lambda for real-time detection, and EMR Serverless for Spark-based analytics.

Redshift Serverless was also explored as the warehouse layer. The namespace and workgroup entered a long `MODIFYING` state during setup, so Redshift was paused for this phase and Athena remained the active SQL analytics layer.

## Current AWS Architecture

The current AWS architecture includes four main paths.

```text
Batch analytics path:
Local pipeline outputs
        ↓
Amazon S3 private data lake
        ↓
AWS Glue Data Catalog
        ↓
Amazon Athena SQL validation
```

```text
Streaming delivery path:
Local streaming producer
        ↓
Amazon Data Firehose
        ↓
Amazon S3 raw streaming zone
```

```text
Real-time detection path:
Local Kinesis producer
        ↓
Amazon Kinesis Data Streams
        ↓
AWS Lambda threat detector
        ↓
Amazon S3 streaming alerts zone
        ↓
AWS Glue crawler
        ↓
Amazon Athena queries
```

```text
Big data processing path:
Amazon S3 processed event features
        ↓
Amazon EMR Serverless Spark job
        ↓
Amazon S3 curated EMR output
        ↓
AWS Glue crawler
        ↓
Amazon Athena queries
```

## AWS Services Used

### Amazon S3

Amazon S3 is used as the central threat lake. It stores raw logs, processed features, curated analytics outputs, model reports, streaming logs, streaming alerts, and EMR outputs.

The S3 bucket was configured to be private. Public access was blocked, bucket owner enforced object ownership was enabled, and default server-side encryption was configured.

The bucket layout is organized like this:

```text
s3://aws-automated-threat-lake-shaydaslayer/
│
├── raw/
│   ├── synthetic/security_events/
│   ├── cicids2017/network_flows/
│   └── streaming/security_events/
│
├── processed/
│   ├── event_features/
│   ├── user_risk_features/
│   ├── ip_risk_features/
│   ├── device_risk_features/
│   ├── department_risk_features/
│   └── device_profile_features/
│
├── curated/
│   ├── alerts/
│   ├── analytics/
│   ├── streaming_alerts/
│   └── emr/department_hourly_risk_summary/
│
├── reports/
├── scripts/
└── logs/
```

### AWS Glue

AWS Glue is used to catalog S3 datasets so they can be queried from Athena.

The first crawler was too broad and grouped multiple datasets into generic tables such as `processed` and `analytics`. This caused schema mismatch errors in Athena because different feature tables had different schemas.

The fix was to create separate crawlers for each dataset folder. This produced cleaner Glue tables such as:

```text
event_features
user_risk_features
ip_risk_features
device_risk_features
department_risk_features
device_profile_features
network_flows
streaming_alerts
department_hourly_risk_summary
```

### Amazon Athena

Athena is used as the SQL validation layer on top of the Glue Data Catalog.

Athena successfully queried the processed feature tables, CICIDS2017 network flow table, and Lambda-generated streaming alerts. This confirmed that the S3 data lake and Glue metadata setup were working.

Example Athena use cases include counting event feature rows, ranking high-risk users, ranking suspicious source IPs, ranking risky devices, counting CICIDS2017 attack types, and analyzing streaming alerts by country, department, and event type.

### Amazon Data Firehose

Firehose is used for streaming delivery into S3.

A local Python producer sends generated security events to the Firehose delivery stream. Firehose buffers the records and writes them into the S3 raw streaming zone.

```text
producer
    ↓
Firehose delivery stream
    ↓
s3://aws-automated-threat-lake-shaydaslayer/raw/streaming/security_events/
```

This validates the streaming ingestion path for raw security logs.

### Amazon Kinesis Data Streams

Kinesis Data Streams is used for real-time event ingestion.

A local Python producer sends simulated security events to the Kinesis stream. Kinesis then triggers the Lambda real-time detector.

```text
producer
    ↓
Kinesis Data Stream
    ↓
Lambda detector
```

The stream used for this project is:

```text
threat-lake-security-events-stream
```

### AWS Lambda

Lambda is used for real-time rule-based threat detection.

The Lambda function consumes Kinesis records, decodes each event, applies scoring logic, and writes high-risk alerts to S3.

The function checks for activity from suspicious countries, failed login attempts, suspicious destination ports, high outbound traffic, sensitive cloud API actions, and admin actions without MFA.

Alerts are written to:

```text
s3://aws-automated-threat-lake-shaydaslayer/curated/streaming_alerts/
```

### Amazon EMR Serverless

EMR Serverless is used for Spark-based big data processing.

A Spark job reads event feature data from S3, groups activity by department and hour, and writes a curated risk summary back to S3.

Input:

```text
s3://aws-automated-threat-lake-shaydaslayer/processed/event_features/
```

Output:

```text
s3://aws-automated-threat-lake-shaydaslayer/curated/emr/department_hourly_risk_summary/
```

The EMR output was then crawled by Glue and queried in Athena.

### Amazon Redshift Serverless

Redshift Serverless was explored as the warehouse layer.

The intended Redshift architecture was:

```text
S3 curated tables
    ↓
Redshift COPY
    ↓
warehouse tables for user, IP, device, and network-flow analytics
```

A namespace and workgroup were created, but both remained in `MODIFYING` status for an extended period during setup. Because Athena was already validating SQL analytics successfully, Redshift was paused for this phase and left as planned future work.

## S3 Bucket Security Configuration

The S3 bucket was configured with private access controls.

The following protections were applied:

```text
BlockPublicAcls=true
IgnorePublicAcls=true
BlockPublicPolicy=true
RestrictPublicBuckets=true
ObjectOwnership=BucketOwnerEnforced
Default encryption=AES256
```

These settings prevent accidental public exposure of security telemetry, even though the current data is synthetic or benchmark data.

## IAM Roles Created

Several IAM roles were created for AWS services.

### Glue Role

```text
AWSAutomatedThreatLakeGlueRole
```

This role allows Glue crawlers to read from the S3 threat lake and create tables in the Glue Data Catalog.

### Firehose Role

```text
AWSAutomatedThreatLakeFirehoseRole
```

This role allows Firehose to write streaming records into the S3 raw streaming zone.

### Lambda Role

```text
AWSAutomatedThreatLakeLambdaRole
```

This role allows Lambda to read from Kinesis, write logs to CloudWatch, and write generated streaming alerts to S3.

### EMR Serverless Role

```text
AWSAutomatedThreatLakeEMRServerlessRole
```

This role allows EMR Serverless Spark jobs to read and write data in the S3 threat lake.

### Redshift Role

```text
AWSAutomatedThreatLakeRedshiftRole
```

This role was created for future Redshift `COPY` operations from S3.

## Athena Validation Queries

The following Athena queries were used to validate the data lake.

### Show Glue tables

```sql
SHOW TABLES IN threat_lake_db;
```

### Count event features

```sql
SELECT COUNT(*) AS total_events
FROM threat_lake_db.event_features;
```

### Top risky users

```sql
SELECT
    user_id,
    user_role,
    department,
    total_events,
    failed_logins,
    suspicious_country_events,
    suspicious_port_events,
    high_outbound_traffic_events,
    user_risk_score,
    label
FROM threat_lake_db.user_risk_features
ORDER BY user_risk_score DESC
LIMIT 10;
```

### Top suspicious IPs

```sql
SELECT
    source_ip,
    total_events,
    unique_users,
    unique_devices,
    failed_logins,
    suspicious_port_events,
    high_outbound_traffic_events,
    ip_risk_score,
    label
FROM threat_lake_db.ip_risk_features
ORDER BY ip_risk_score DESC
LIMIT 10;
```

### Device risk ranking

```sql
SELECT
    device_id,
    device_type,
    device_os,
    total_events,
    unique_users,
    unique_source_ips,
    suspicious_port_events,
    high_outbound_traffic_events,
    device_risk_score,
    label
FROM threat_lake_db.device_risk_features
ORDER BY device_risk_score DESC
LIMIT 10;
```

### CICIDS2017 attack counts

```sql
SELECT
    attack_type,
    COUNT(*) AS flow_count
FROM threat_lake_db.network_flows
GROUP BY attack_type
ORDER BY flow_count DESC;
```

### Streaming alerts by event type

```sql
SELECT
    event_type,
    COUNT(*) AS alert_count
FROM threat_lake_db.streaming_alerts
GROUP BY event_type
ORDER BY alert_count DESC;
```

### Highest-risk streaming alerts

```sql
SELECT
    detected_at,
    event_id,
    event_type,
    user_id,
    user_role,
    department,
    source_ip,
    country,
    risk_score,
    attack_type
FROM threat_lake_db.streaming_alerts
ORDER BY risk_score DESC
LIMIT 20;
```

## Important Issue Encountered

The first Glue crawler was pointed at broad S3 prefixes such as:

```text
s3://bucket/raw/
s3://bucket/processed/
s3://bucket/curated/
```

This caused Glue to group different datasets into broad tables like:

```text
processed
analytics
cicids2017
synthetic
alerts
```

When Athena queried the `processed` table, it produced a schema mismatch error because feature tables with different schemas were treated as partitions of one table.

The fix was to delete the broad tables and create separate crawlers for each dataset folder.

This produced clean tables and resolved the Athena schema mismatch issue.

## Current Completed AWS Milestones

The following AWS milestones have been completed:

```text
created private S3 threat lake bucket
uploaded local pipeline outputs to S3
created Glue database
created specific Glue crawlers
validated tables in Athena
configured Firehose streaming delivery to S3
created Kinesis stream
deployed Lambda real-time threat detector
wrote streaming alerts to S3
cataloged streaming alerts with Glue
queried streaming alerts in Athena
created EMR Serverless Spark job
wrote EMR curated output to S3
cataloged EMR output with Glue
queried EMR output in Athena
```

## Current AWS Architecture Summary

```text
Local batch pipeline
        ↓
S3 raw / processed / curated zones
        ↓
Glue Data Catalog
        ↓
Athena SQL validation
```

```text
Streaming producer
        ↓
Firehose
        ↓
S3 raw streaming logs
```

```text
Streaming producer
        ↓
Kinesis Data Streams
        ↓
Lambda real-time detector
        ↓
S3 streaming alerts
        ↓
Glue
        ↓
Athena
```

```text
S3 event features
        ↓
EMR Serverless Spark
        ↓
S3 curated EMR output
        ↓
Glue
        ↓
Athena
```

## Cleanup and Cost Notes

To control costs, EMR Serverless applications should be stopped when not actively used.

Redshift Serverless was paused because the namespace and workgroup remained in `MODIFYING` status. It should be checked later and deleted if it is not needed.

S3, Glue catalog metadata, and Athena query result storage may continue to exist unless manually removed.

## Future Work

Future AWS improvements include finishing Redshift Serverless warehouse loading, converting CSV datasets to Parquet for better Athena performance, adding Terraform infrastructure as code, adding CloudWatch dashboards and alarms, adding Step Functions orchestration, adding model artifact storage in S3, adding a scheduled retraining pipeline, adding QuickSight dashboarding, tightening IAM policies further, and adding automated cleanup scripts.

## Summary

The AWS deployment now supports both batch and streaming cybersecurity analytics.

The project has a private S3 threat lake, Glue catalog tables, Athena SQL validation, Firehose streaming ingestion, Kinesis-based real-time Lambda detection, and EMR Serverless Spark processing. This makes the project much deeper than a local machine learning notebook because it demonstrates an end-to-end cloud security data platform.
