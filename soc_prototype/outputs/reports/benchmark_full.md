# Benchmark (full features)

Training rows: 18,775 | Test rows: 46,938 | Features: 31 | CV: 5-fold stratified, domain-grouped | Imbalance handling: class_weight | Seed: 42

| Model | CV Recall | CV F1 | CV F2 | CV ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test ROC-AUC | Latency ms/URL (single, end-to-end) | Latency ms/URL (batch, model only) | Fit time s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.9942 ± 0.0038 | 0.9970 ± 0.0020 | 0.9954 | 0.9984 | 0.9964 | 0.9995 | 0.992 | 0.9958 | 0.9982 | 2.394 | 0.0003 | 0.21 |
| Decision Tree | 0.9956 ± 0.0026 | 0.9977 ± 0.0014 | 0.9964 | 0.9976 | 0.9967 | 0.9989 | 0.9934 | 0.9962 | 0.9959 | 2.323 | 0.0003 | 0.04 |
| Random Forest | 0.9955 ± 0.0031 | 0.9967 ± 0.0019 | 0.996 | 0.9988 | 0.9972 | 0.999 | 0.9944 | 0.9967 | 0.9986 | 74.06 | 0.0057 | 0.96 |
| SVM (RBF) | 0.9962 ± 0.0029 | 0.9979 ± 0.0014 | 0.9969 | 0.9985 | 0.9974 | 0.9995 | 0.9944 | 0.9969 | 0.9978 | 3.01 | 0.0155 | 2.72 |
| XGBoost | 0.9952 ± 0.0025 | 0.9973 ± 0.0014 | 0.9961 | 0.9984 | 0.9972 | 0.9991 | 0.9943 | 0.9967 | 0.9986 | 2.553 | 0.0018 | 0.38 |

CV values are mean ± standard deviation over folds. Test values come from the untouched hold-out set (threshold 0.5). Latency was measured on the build machine and will differ on other hardware.