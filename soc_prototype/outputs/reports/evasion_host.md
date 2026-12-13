# Adversarial-evasion test (objective O8)

Known phishing URLs from the hold-out test set were rewritten the way an attacker could (offline string edits, nothing was fetched). Each cell shows the share still detected: before -> after the rewrite. Lower 'after' means the model is easier to evade.

| Rewrite | n | Logistic Regression | Decision Tree | Random Forest | SVM (RBF) | XGBoost |
|---|---|---|---|---|---|---|
| Remove lure words (login, secure, verify, account, ...) from the host name | 154 | 0.90 -> 0.66 | 0.86 -> 0.66 | 0.79 -> 0.74 | 0.69 -> 0.56 | 0.81 -> 0.70 |
| Remove hyphens and digits from the host name | 974 | 0.72 -> 0.62 | 0.72 -> 0.68 | 0.78 -> 0.67 | 0.68 -> 0.61 | 0.78 -> 0.67 |
| Keep only the registered domain (drop every sub-domain) | 1,023 | 0.74 -> 0.66 | 0.74 -> 0.66 | 0.75 -> 0.70 | 0.69 -> 0.66 | 0.74 -> 0.69 |
| Swap letters for look-alike digits in the domain (o to 0, l to 1, e to 3) | 1,865 | 0.55 -> 0.55 | 0.55 -> 0.51 | 0.59 -> 0.73 | 0.52 -> 0.47 | 0.58 -> 0.73 |
| Move the page to a sub-domain of a free hosting platform (netlify.app) | 1,983 | 0.55 -> 1.00 | 0.56 -> 1.00 | 0.59 -> 1.00 | 0.52 -> 1.00 | 0.58 -> 1.00 |
| Hide the URL behind a public URL shortener (bit.ly) | 2,000 | 0.55 -> 1.00 | 0.56 -> 1.00 | 0.59 -> 1.00 | 0.53 -> 1.00 | 0.59 -> 1.00 |
| Re-register as a short, letters-only .com name | 1,885 | 0.54 -> 0.08 | 0.54 -> 0.07 | 0.58 -> 0.09 | 0.51 -> 0.07 | 0.57 -> 0.08 |

Caveat: the rewritten URLs are hypothetical and were never checked for existence. The test shows which URL properties each model relies on, not how often real attackers use each trick.