| Strategy | P | R | F1 | FP-red | Recall-loss | Abstain | Tok/finding | Calls |
|---|---|---|---|---|---|---|---|---|
| S0_none | 0.405 | 1.000 | 0.576 | 0.000 | 0.000 | 0.000 | 0 | 0 |
| S1_single | 0.700 | 1.000 | 0.824 | 0.708 | 0.000 | 0.041 | 2893 | 121 |
| S3_court | 0.653 | 0.959 | 0.777 | 0.653 | 0.041 | 0.099 | 20660 | 605 |
| S4_abstain(S3_court,tau=0.8) | 0.658 | 0.980 | 0.787 | 0.653 | 0.020 | 0.107 | 20660 | 605 |

{"S1_single": {"rerun": 12, "still_failed": 3}, "S3_court": {"rerun": 13, "still_failed": 3}, "S4_abstain(S3_court,tau=0.8)": {"rerun": 13, "still_failed": 3}}