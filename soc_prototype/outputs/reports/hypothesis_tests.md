# Hypothesis tests

Significance level α = 0.05. Positive class = phishing.

## Feature scope: host

* **H0:** The mean recall of XGBoost is not higher than that of Logistic Regression.
* **H1:** The mean recall of XGBoost is higher than that of Logistic Regression (one-sided).

### Test 1: corrected resampled t-test on cross-validation folds

| Metric | Mean difference (ensemble − baseline) | t | df | p (one-sided) | Decision |
|---|---|---|---|---|---|
| recall | +0.0036 | 0.412 | 4 | 0.3509 | Fail to reject H0 |
| f1 | +0.0037 | 0.628 | 4 | 0.2819 | Fail to reject H0 |
| roc_auc | +0.0052 | 0.670 | 4 | 0.2698 | Fail to reject H0 |

### Test 2: exact McNemar test on the hold-out test set

Separate hypothesis. H0: both models make errors on the test URLs at the same rate (two-sided). It covers all errors, not recall only.

* XGBoost right / Logistic Regression wrong: 684
* XGBoost wrong / Logistic Regression right: 554
* p (two-sided) = 0.0002431 → Reject H0: the two models' error rates differ

Test-set recall difference: +0.0023 (95 % bootstrap CI +0.00005 to +0.00453; an interval that includes 0 means no clear recall difference on the test set).

Deployed-model rule (highest mean CV F2): **XGBoost**.

## Feature scope: full

* **H0:** The mean recall of Random Forest is not higher than that of Logistic Regression.
* **H1:** The mean recall of Random Forest is higher than that of Logistic Regression (one-sided).

### Test 1: corrected resampled t-test on cross-validation folds

| Metric | Mean difference (ensemble − baseline) | t | df | p (one-sided) | Decision |
|---|---|---|---|---|---|
| recall | -0.0005 | -2.667 | 4 | 0.972 | Fail to reject H0 |
| f1 | +0.0012 | 0.367 | 4 | 0.366 | Fail to reject H0 |
| roc_auc | +0.0004 | 0.712 | 4 | 0.2578 | Fail to reject H0 |

### Test 2: exact McNemar test on the hold-out test set

Separate hypothesis. H0: both models make errors on the test URLs at the same rate (two-sided). It covers all errors, not recall only.

* Random Forest right / Logistic Regression wrong: 15
* Random Forest wrong / Logistic Regression right: 37
* p (two-sided) = 0.003185 → Reject H0: the two models' error rates differ

Test-set recall difference: -0.0006 (95 % bootstrap CI -0.00111 to +0.00000; an interval that includes 0 means no clear recall difference on the test set).

Deployed-model rule (highest mean CV F2): **SVM (RBF)**.

### Notes for the report

* With 5 folds the t-test has only 4 degrees of freedom, so it has low power: a real but small difference may not reach significance.
* The Nadeau and Bengio correction is used because ordinary paired t-tests over cross-validation folds underestimate variance (training sets overlap).
* McNemar compares the two models' errors on the same test URLs and needs no repeated training.
* A statistically significant difference is not automatically a practically important one; report the size of the difference as well.