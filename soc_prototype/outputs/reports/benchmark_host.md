# Benchmark (host features)

Training rows: 18,775 | Test rows: 46,938 | Features: 17 | CV: 5-fold stratified, domain-grouped | Imbalance handling: class_weight | Seed: 42

| Model | CV Recall | CV F1 | CV F2 | CV ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test ROC-AUC | Latency ms/URL (single, end-to-end) | Latency ms/URL (batch, model only) | Fit time s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.6807 ± 0.0839 | 0.7787 ± 0.0588 | 0.7165 | 0.8454 | 0.8367 | 0.9159 | 0.6783 | 0.7794 | 0.846 | 2.509 | 0.0006 | 0.22 |
| Decision Tree | 0.6731 ± 0.0851 | 0.7747 ± 0.0595 | 0.71 | 0.8407 | 0.8082 | 0.907 | 0.6119 | 0.7308 | 0.8161 | 2.118 | 0.0002 | 0.03 |
| Random Forest | 0.6824 ± 0.0824 | 0.7799 ± 0.0556 | 0.7179 | 0.8491 | 0.8141 | 0.9202 | 0.6165 | 0.7383 | 0.851 | 62.94 | 0.0098 | 1.44 |
| SVM (RBF) | 0.6736 ± 0.0841 | 0.7793 ± 0.0587 | 0.7119 | 0.8444 | 0.8391 | 0.9344 | 0.6688 | 0.7796 | 0.8392 | 3.369 | 0.29 | 31.96 |
| XGBoost | 0.6844 ± 0.0826 | 0.7823 ± 0.0561 | 0.7201 | 0.8506 | 0.8394 | 0.9214 | 0.6806 | 0.7829 | 0.8552 | 2.532 | 0.0016 | 0.16 |

CV values are mean ± standard deviation over folds. Test values come from the untouched hold-out set (threshold 0.5). Latency was measured on the build machine and will differ on other hardware.