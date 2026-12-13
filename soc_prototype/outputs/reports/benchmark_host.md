# Benchmark (host features)

Training rows: 18,775 | Test rows: 46,938 | Features: 17 | CV: 5-fold stratified, domain-grouped | Imbalance handling: class_weight | Seed: 42

| Model | CV Recall | CV F1 | CV F2 | CV ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test ROC-AUC | Latency ms/URL (single, end-to-end) | Latency ms/URL (batch, model only) | Fit time s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.6807 ± 0.0839 | 0.7787 ± 0.0588 | 0.7165 | 0.8454 | 0.8367 | 0.9159 | 0.6783 | 0.7794 | 0.846 | 3.083 | 0.0005 | 0.06 |
| Decision Tree | 0.6731 ± 0.0851 | 0.7747 ± 0.0595 | 0.71 | 0.8407 | 0.8082 | 0.907 | 0.6119 | 0.7308 | 0.8161 | 2.005 | 0.0002 | 0.02 |
| Random Forest | 0.6832 ± 0.0825 | 0.7800 ± 0.0551 | 0.7185 | 0.8455 | 0.8135 | 0.9166 | 0.6179 | 0.7382 | 0.8475 | 93.803 | 0.0071 | 1.22 |
| SVM (RBF) | 0.6736 ± 0.0841 | 0.7793 ± 0.0587 | 0.7119 | 0.8444 | 0.8391 | 0.9344 | 0.6688 | 0.7796 | 0.8392 | 4.552 | 0.2586 | 30.95 |
| XGBoost | 0.6844 ± 0.0826 | 0.7823 ± 0.0561 | 0.7201 | 0.8506 | 0.8394 | 0.9214 | 0.6806 | 0.7829 | 0.8552 | 3.378 | 0.0012 | 0.23 |

CV values are mean ± standard deviation over folds. Test values come from the untouched hold-out set (threshold 0.5). Latency was measured on the build machine and will differ on other hardware.