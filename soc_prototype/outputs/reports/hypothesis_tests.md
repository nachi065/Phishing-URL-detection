# Hypothesis tests

Significance level α = 0.05. Positive class = phishing.

## Feature scope: host

* **H0:** The mean recall of Random Forest is not higher than that of Logistic Regression.
* **H1:** The mean recall of Random Forest is higher than that of Logistic Regression (one-sided).

### Test 1: corrected resampled t-test on cross-validation folds

| Metric | Mean difference (ensemble − baseline) | t | df | p (one-sided) | Decision |
|---|---|---|---|---|---|
| recall | +0.0453 | 3.946 | 4 | 0.00844 | Reject H0 |
| f1 | +0.0174 | 1.114 | 4 | 0.1638 | Fail to reject H0 |
| roc_auc | +0.0208 | 4.917 | 4 | 0.003974 | Reject H0 |

### Test 2: exact McNemar test on the hold-out test set

Separate hypothesis. H0: both models make errors on the test URLs at the same rate (two-sided). It covers all errors, not recall only.

* Random Forest right / Logistic Regression wrong: 2,009
* Random Forest wrong / Logistic Regression right: 2,055
* p (two-sided) = 0.4803 → Fail to reject H0: no evidence that the error rates differ

Test-set recall difference: +0.0405 (95 % bootstrap CI +0.03652 to +0.04448; an interval that includes 0 means no clear recall difference on the test set).

Deployed-model rule (highest mean CV F2): **Random Forest**. Deployed instead by explicit choice (--deploy-model): **XGBoost**.

## Feature scope: full

* **H0:** The mean recall of XGBoost is not higher than that of Logistic Regression.
* **H1:** The mean recall of XGBoost is higher than that of Logistic Regression (one-sided).

### Test 1: corrected resampled t-test on cross-validation folds

| Metric | Mean difference (ensemble − baseline) | t | df | p (one-sided) | Decision |
|---|---|---|---|---|---|
| recall | +0.0145 | 2.816 | 4 | 0.024 | Reject H0 |
| f1 | +0.0090 | 3.610 | 4 | 0.01128 | Reject H0 |
| roc_auc | +0.0032 | 1.583 | 4 | 0.09424 | Fail to reject H0 |

### Test 2: exact McNemar test on the hold-out test set

Separate hypothesis. H0: both models make errors on the test URLs at the same rate (two-sided). It covers all errors, not recall only.

* XGBoost right / Logistic Regression wrong: 577
* XGBoost wrong / Logistic Regression right: 82
* p (two-sided) = 1.497e-92 → Reject H0: the two models' error rates differ

Test-set recall difference: +0.0189 (95 % bootstrap CI +0.01692 to +0.02117; an interval that includes 0 means no clear recall difference on the test set).

Deployed-model rule (highest mean CV F2): **XGBoost**.

### Notes for the report

* With 5 folds the t-test has only 4 degrees of freedom, so it has low power: a real but small difference may not reach significance.
* The Nadeau and Bengio correction is used because ordinary paired t-tests over cross-validation folds underestimate variance (training sets overlap).
* McNemar compares the two models' errors on the same test URLs and needs no repeated training.
* A statistically significant difference is not automatically a practically important one; report the size of the difference as well.