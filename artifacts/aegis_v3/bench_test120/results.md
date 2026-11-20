# OWASP Benchmark Python — split=test, n=121, playbook=on, mode=research

| Strategy | P | R | F1 | FP-red | Recall-loss | Abstain | Tok/finding | Calls |
|---|---|---|---|---|---|---|---|---|
| S0_none | 0.405 | 1.000 | 0.576 | 0.000 | 0.000 | 0.000 | 0 | 0 |
| S1_single | 0.576 | 1.000 | 0.731 | 0.500 | 0.000 | 0.264 | 2759 | 121 |
| S3_court | 0.545 | 0.980 | 0.701 | 0.444 | 0.020 | 0.314 | 17432 | 605 |
| S4_abstain(S3_court,tau=0.8) | 0.545 | 0.980 | 0.701 | 0.444 | 0.020 | 0.314 | 17432 | 605 |