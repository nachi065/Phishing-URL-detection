# Benchmark (full features)

Training rows: 18,775 | Test rows: 46,938 | Features: 31 | CV: 5-fold stratified, domain-grouped | Imbalance handling: class_weight | Seed: 42

| Model | CV Recall | CV F1 | CV F2 | CV ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test ROC-AUC | Latency ms/URL (single, end-to-end) | Latency ms/URL (batch, model only) | Fit time s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.9960 ± 0.0031 | 0.9956 ± 0.0056 | 0.9958 | 0.9984 | 0.9977 | 0.9996 | 0.9949 | 0.9973 | 0.9979 | 1.958 | 0.0003 | 0.36 |
| Decision Tree | 0.9956 ± 0.0026 | 0.9977 ± 0.0014 | 0.9964 | 0.9976 | 0.9967 | 0.9989 | 0.9934 | 0.9962 | 0.9959 | 1.85 | 0.0003 | 0.03 |
| Random Forest | 0.9955 ± 0.0031 | 0.9967 ± 0.0019 | 0.996 | 0.9988 | 0.9972 | 0.999 | 0.9944 | 0.9967 | 0.9986 | 94.252 | 0.0053 | 1.12 |
| SVM (RBF) | 0.9962 ± 0.0029 | 0.9979 ± 0.0014 | 0.9969 | 0.9985 | 0.9974 | 0.9995 | 0.9944 | 0.9969 | 0.9978 | 2.815 | 0.0152 | 2.52 |
| XGBoost | 0.9950 ± 0.0028 | 0.9967 ± 0.0020 | 0.9957 | 0.9983 | 0.9972 | 0.999 | 0.9944 | 0.9967 | 0.9984 | 2.649 | 0.0012 | 0.27 |

CV values are mean ± standard deviation over folds. Test values come from the untouched hold-out set (threshold 0.5). Latency was measured on the build machine and will differ on other hardware.