# Limitations and Validation Strategy

## Purpose

This project uses both synthetic enterprise security telemetry and the CICIDS2017 benchmark dataset. The synthetic data is used to build and test the full end-to-end threat detection pipeline, while the CICIDS2017 dataset is used as an external benchmark for validating network intrusion detection performance.

This distinction is important because synthetic data and benchmark data serve different purposes. The synthetic dataset is useful for simulating a complete security operations environment with users, devices, departments, cloud API actions, authentication events, network events, attack campaigns, feature engineering, and entity-level risk modeling. CICIDS2017 is used because it gives real labeled network-flow data that can test whether or not the modeling approach works beyond the synthetic simulation.

## Synthetic Dataset Limitations

The synthetic enterprise dataset is intentionally structured so that the pipeline can detect known attack patterns, and because these attacks are generated with clear behavioral signals, some models can achieve unusually high performance. For example, event-level and device-level models can perform extremely well because malicious events most of the time have obvious indicators like suspicious countries, suspicious ports, high outbound traffic, repeated failed login attempts, or risky API actions. This makes the synthetic dataset valuable for validating the pipeline, but it shouldn't be treated as proof that the model would perform equally well in a real production environment. The purpose of the synthetic data isn't to perfectly reproduce real cyberattacks. Its purpose is to create a controlled environment where the full architecture can be developed, tested, and explained.

## Rule-Assisted vs. Behavior-Only Models

The project separates models into rule-assisted and behavior-only groups.

Rule-assisted models include engineered risk-score features such as event risk score, user risk score, IP risk score, device risk score, maximum event risk score, average event risk score, and suspicious activity counts. These features are useful in a practical security system because many real platforms combine rules, heuristics, and machine learning, but they can also inflate model performance because the model receives highly informative handcrafted indicators.

Behavior-only models remove the most obvious risk-score features and rely instead on more direct behavioral signals. These models are more useful for evaluating whether or not behavioral patterns are predictive without directly feeding the model a precomputed risk score.

If behavior-only models still perform extremely well, that pretty much means that the synthetic attack patterns are still relatively easy to separate from benign behavior. This is useful for pipeline validation, but future work should plan to make the simulation noisier and more realistic.

## CICIDS2017 Benchmark Validation

CICIDS2017 is used as an external benchmark dataset for network intrusion detection. Unlike the synthetic enterprise dataset, CICIDS2017 provides labeled network-flow records with attack categories and benign traffic.

The CICIDS2017 model isn't supposed to replace the synthetic enterprise pipeline but instead it provides a second validation track. The synthetic data tests if the full SOC-style architecture works across authentication, network, cloud API, user, IP, device, department, and campaign-level features. CICIDS2017 tests if the model can perform well on a real benchmark network-flow dataset.

Strong CICIDS2017 performance should still be interpreted carefully. Benchmark intrusion datasets sometimes contain patterns that machine learning models can separate very well, especially tree-based models like Random Forests. High benchmark accuracy doesn't automatically guarantee strong production performance against evolving real-world attacks.

## Evaluation Limitations

The current evaluation uses standard train/test splits. This is useful for early experimentation, but production threat detection systems should eventually use time-based validation. In a real environment, models are trained on past security activity and evaluated on future activity. A random split can accidentally make the task easier by allowing similar attack patterns to appear in both training and testing data.

A stronger future evaluation strategy would include:

- training on earlier days and testing on later days
- separating attack campaigns so the same campaign doesn't show up  in both training/testing
- evaluating performance by attack type
- measuring false positives separately from false negatives
- comparing rule-assisted and behavior-only models
- monitoring performance over time

## False Positives and False Negatives

In cybersecurity, accuracy alone isn't enough because a model can have high accuracy while still missing important attacks if malicious events are rare.

Precision and recall are especially important. High precision means that alerts are more likely to be real threats, which reduces analyst fatigue. High recall means that the model catches more actual attacks, which reduces missed threats.

The tradeoff between these metrics is importnat because a security operations center could prefer higher recall for critical threats, even if that creates more false positives. For lower-severity alerts, higher precision may be more important so analysts are not overwhelmed.

## Production Considerations

A production-ready threat detection platform would need additional components beyond the current project.

Future improvements could include:

- time-based model validation
- model drift monitoring
- feature drift monitoring
- alert feedback from analysts
- integration with threat intelligence feeds
- severity-based alert prioritization
- automated retraining pipelines
- explainability tools such as SHAP
- dashboarding in QuickSight or Tableau
- stricter IAM least-privilege policies
- CloudWatch monitoring for pipeline failures
- cost controls for EMR, Redshift, and Kinesis

## Summary

The current project is best understood as a cloud-native cybersecurity analytics and machine learning platform prototype. The synthetic dataset validates the full end-to-end pipeline and supports realistic SOC-style feature engineering. CICIDS2017 provides external benchmark validation for network intrusion detection. Together, they make the project stronger than using only synthetic data or only a benchmark CSV.

The model results should be interpreted as evidence that the pipeline works, not as a claim of production-ready threat detection accuracy. The next stage is to move the validated local pipeline into AWS using S3, Kinesis, Firehose, Glue, EMR, Lambda, Redshift, IAM, and monitoring services.