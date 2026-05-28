from pyspark.sql import SparkSession
from pyspark.sql.functions import (
    avg,
    col,
    count,
    max,
    sum as spark_sum,
)


BUCKET_NAME = "aws-automated-threat-lake-shaydaslayer"

INPUT_PATH = f"s3://{BUCKET_NAME}/processed/event_features/"
OUTPUT_PATH = f"s3://{BUCKET_NAME}/curated/emr/department_hourly_risk_summary/"


def main():
    spark = (
        SparkSession.builder
        .appName("ThreatLakeDepartmentHourlyRiskSummary")
        .getOrCreate()
    )

    events = (
        spark.read
        .option("header", "true")
        .option("inferSchema", "true")
        .csv(INPUT_PATH)
    )

    summary = (
        events
        .groupBy("department", "hour")
        .agg(
            count("*").alias("total_events"),
            spark_sum("label").alias("malicious_events"),
            spark_sum("is_failed_login").alias("failed_logins"),
            spark_sum("is_suspicious_country").alias("suspicious_country_events"),
            spark_sum("is_suspicious_port").alias("suspicious_port_events"),
            spark_sum("high_outbound_traffic").alias("high_outbound_traffic_events"),
            avg("event_risk_score").alias("avg_event_risk_score"),
            max("event_risk_score").alias("max_event_risk_score"),
        )
        .withColumn(
            "malicious_event_rate",
            col("malicious_events") / col("total_events")
        )
    )

    (
        summary
        .coalesce(1)
        .write
        .mode("overwrite")
        .option("header", "true")
        .csv(OUTPUT_PATH)
    )

    spark.stop()


if __name__ == "__main__":
    main()