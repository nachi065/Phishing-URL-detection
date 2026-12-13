# Benchmark (full features)

Training rows: 19,978 | Test rows: 54,938 | Features: 31 | CV: 5-fold stratified, domain-grouped | Imbalance handling: class_weight | Seed: 42

| Model | CV Recall | CV F1 | CV F2 | CV ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test ROC-AUC | Latency ms/URL (single, end-to-end) | Latency ms/URL (batch, model only) | Fit time s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Logistic Regression | 0.9667 ± 0.0153 | 0.9792 ± 0.0081 | 0.9717 | 0.9930 | 0.9829 | 0.9899 | 0.9628 | 0.9762 | 0.9932 | 2.478 | 0.0002 | 0.35 |
| Decision Tree | 0.9769 ± 0.0104 | 0.9860 ± 0.0059 | 0.9805 | 0.9921 | 0.9888 | 0.9914 | 0.9778 | 0.9845 | 0.992 | 2.217 | 0.0003 | 0.04 |
| Random Forest | 0.9809 ± 0.0099 | 0.9883 ± 0.0050 | 0.9838 | 0.9970 | 0.9917 | 0.9964 | 0.9806 | 0.9885 | 0.9974 | 96.743 | 0.0059 | 1.19 |
| SVM (RBF) | 0.9758 ± 0.0111 | 0.9876 ± 0.0058 | 0.9804 | 0.9909 | 0.9905 | 0.9988 | 0.975 | 0.9867 | 0.9916 | 3.583 | 0.0371 | 4.49 |
| XGBoost | 0.9811 ± 0.0094 | 0.9882 ± 0.0050 | 0.9839 | 0.9962 | 0.9919 | 0.996 | 0.9818 | 0.9888 | 0.997 | 2.795 | 0.0019 | 0.43 |

CV values are mean ± standard deviation over folds. Test values come from the untouched hold-out set (threshold 0.5). Latency was measured on the build machine and will differ on other hardware.