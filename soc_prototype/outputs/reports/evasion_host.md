# Adversarial-evasion test (objective O8)

Known phishing URLs from the hold-out test set were rewritten the way an attacker could (offline string edits, nothing was fetched). Each cell shows the share still detected: before -> after the rewrite. Lower 'after' means the model is easier to evade.

| Rewrite | n | Logistic Regression | Decision Tree | Random Forest | SVM (RBF) | XGBoost |
|---|---|---|---|---|---|---|
| Remove lure words (login, secure, verify, account, ...) from the host name | 131 | 0.96 -> 0.85 | 0.92 -> 0.84 | 0.92 -> 0.84 | 0.92 -> 0.83 | 0.96 -> 0.83 |
| Remove hyphens and digits from the host name | 919 | 0.88 -> 0.82 | 0.90 -> 0.78 | 0.88 -> 0.82 | 0.87 -> 0.81 | 0.89 -> 0.82 |
| Keep only the registered domain (drop every sub-domain) | 991 | 1.00 -> 0.68 | 0.97 -> 0.20 | 0.99 -> 0.31 | 1.00 -> 0.69 | 0.99 -> 0.70 |
| Swap letters for look-alike digits in the domain (o to 0, l to 1, e to 3) | 1,849 | 0.66 -> 0.84 | 0.60 -> 0.98 | 0.60 -> 0.90 | 0.66 -> 0.87 | 0.67 -> 0.93 |
| Move the page to a sub-domain of a free hosting platform (netlify.app) | 1,986 | 0.67 -> 1.00 | 0.61 -> 1.00 | 0.62 -> 1.00 | 0.67 -> 1.00 | 0.68 -> 1.00 |
| Hide the URL behind a public URL shortener (bit.ly) | 2,000 | 0.68 -> 1.00 | 0.62 -> 0.00 | 0.62 -> 1.00 | 0.67 -> 1.00 | 0.68 -> 1.00 |
| Re-register as a short, letters-only .com name | 1,901 | 0.66 -> 0.04 | 0.60 -> 0.02 | 0.60 -> 0.03 | 0.66 -> 0.04 | 0.67 -> 0.04 |

Caveat: the rewritten URLs are hypothetical and were never checked for existence. The test shows which URL properties each model relies on, not how often real attackers use each trick.