# Benchmark (host features)

Training rows: 19,978 | Test rows: 54,938 | Features: 17 | CV: 5-fold stratified, domain-grouped | Imbalance handling: class_weight | Seed: 42

| Model | CV Recall | CV F1 | CV F2 | CV ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test ROC-AUC | Latency ms/URL (single, end-to-end) | Latency ms/URL (batch, model only) | Fit time s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.5715 ± 0.1526 | 0.6894 ± 0.1071 | 0.6123 | 0.8055 | 0.8134 | 0.8952 | 0.5511 | 0.6822 | 0.7966 | 1.892 | 0.0002 | 0.04 |
| Decision Tree | 0.5857 ± 0.1465 | 0.6982 ± 0.1019 | 0.6249 | 0.8014 | 0.814 | 0.8894 | 0.5574 | 0.6853 | 0.8017 | 2.004 | 0.0002 | 0.03 |
| Random Forest | 0.6168 ± 0.1376 | 0.7068 ± 0.0860 | 0.6488 | 0.8264 | 0.8126 | 0.8464 | 0.5916 | 0.6964 | 0.8198 | 87.114 | 0.0066 | 1.17 |
| SVM (RBF) | 0.5599 ± 0.1604 | 0.6969 ± 0.1144 | 0.6063 | 0.8139 | 0.8187 | 0.954 | 0.5265 | 0.6785 | 0.7923 | 3.128 | 0.2622 | 38.25 |
| XGBoost | 0.6071 ± 0.1417 | 0.7079 ± 0.0871 | 0.6426 | 0.8251 | 0.8173 | 0.8685 | 0.5861 | 0.6999 | 0.8219 | 3.051 | 0.0008 | 0.18 |

CV values are mean ± standard deviation over folds. Test values come from the untouched hold-out set (threshold 0.5). Latency was measured on the build machine and will differ on other hardware.