-- Show all available tables
SHOW TABLES IN threat_lake_db;

-- Preview streaming alerts
SELECT *
FROM threat_lake_db.streaming_alerts
LIMIT 10;

-- Count streaming alerts
SELECT COUNT(*) AS total_streaming_alerts
FROM threat_lake_db.streaming_alerts;

-- Alert count by event type
SELECT
    event_type,
    COUNT(*) AS alert_count
FROM threat_lake_db.streaming_alerts
GROUP BY event_type
ORDER BY alert_count DESC;

-- Highest-risk streaming alerts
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

-- Alerts by country
SELECT
    country,
    COUNT(*) AS alert_count,
    AVG(risk_score) AS avg_risk_score,
    MAX(risk_score) AS max_risk_score
FROM threat_lake_db.streaming_alerts
GROUP BY country
ORDER BY alert_count DESC;

-- Alerts by department
SELECT
    department,
    COUNT(*) AS alert_count,
    AVG(risk_score) AS avg_risk_score,
    MAX(risk_score) AS max_risk_score
FROM threat_lake_db.streaming_alerts
GROUP BY department
ORDER BY alert_count DESC;