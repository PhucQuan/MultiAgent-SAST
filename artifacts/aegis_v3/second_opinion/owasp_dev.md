Paired bootstrap, 10000 resamples (seed 0), 95% percentile intervals; 127 findings + 59 missed real cases = 186 units.

| Strategy | Precision | Recall | F1 | FP removed |
|---|---|---|---|---|
| detector | 0.559 [0.472, 0.647] | 0.546 [0.459, 0.632] | 0.553 [0.475, 0.622] | 0.000 [0.000, 0.000] |
| batch triage | 0.670 [0.579, 0.759] | 0.546 [0.459, 0.632] | 0.602 [0.524, 0.672] | 0.375 [0.250, 0.500] |
| second opinion | 0.854 [0.772, 0.925] | 0.538 [0.452, 0.623] | 0.660 [0.582, 0.731] | 0.786 [0.672, 0.887] |

| Difference | ΔPrecision | ΔF1 | ΔFP removed | McNemar (b, c, p) |
|---|---|---|---|---|
| detector-batch triage | -0.111 [-0.158, -0.067] | -0.049 [-0.071, -0.029] | -0.375 [-0.500, -0.250] | 21, 0, p=9.5e-07 |
| batch triage-second opinion | -0.184 [-0.258, -0.117] | -0.059 [-0.089, -0.030] | -0.411 [-0.542, -0.283] | 23, 1, p=3e-06 |
| detector-second opinion | -0.295 [-0.375, -0.222] | -0.108 [-0.145, -0.074] | -0.786 [-0.887, -0.672] | 44, 1, p=2.6e-12 |


Real vulnerabilities dismissed: 1 (BenchmarkTest00065:CWE-614)
