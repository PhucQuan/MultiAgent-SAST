Paired bootstrap, 10000 resamples (seed 0), 95% percentile intervals; 316 findings + 162 missed real cases = 478 units.

| Strategy | Precision | Recall | F1 | FP removed |
|---|---|---|---|---|
| detector | 0.506 [0.451, 0.562] | 0.497 [0.443, 0.552] | 0.502 [0.453, 0.547] | 0.000 [0.000, 0.000] |
| batch triage | 0.600 [0.539, 0.659] | 0.484 [0.431, 0.539] | 0.536 [0.486, 0.584] | 0.333 [0.260, 0.406] |
| second opinion | 0.757 [0.698, 0.815] | 0.484 [0.431, 0.539] | 0.591 [0.540, 0.639] | 0.679 [0.604, 0.752] |

| Difference | ΔPrecision | ΔF1 | ΔFP removed | McNemar (b, c, p) |
|---|---|---|---|---|
| detector-batch triage | -0.094 [-0.122, -0.067] | -0.035 [-0.050, -0.019] | -0.333 [-0.406, -0.260] | 52, 4, p=1.1e-11 |
| batch triage-second opinion | -0.157 [-0.198, -0.120] | -0.055 [-0.070, -0.041] | -0.346 [-0.422, -0.273] | 54, 0, p=1.1e-16 |
| detector-second opinion | -0.251 [-0.297, -0.208] | -0.089 [-0.111, -0.068] | -0.679 [-0.752, -0.604] | 106, 4, p=9.2e-27 |


Real vulnerabilities dismissed: 4 (BenchmarkTest00066:CWE-614, BenchmarkTest00336:CWE-614, BenchmarkTest00719:CWE-614, BenchmarkTest01177:CWE-614)
