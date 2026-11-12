"""Print per-family metrics for all modes from triage score JSONs."""
import json
import pathlib
import sys


def show(score_dir: str) -> None:
    path = list(pathlib.Path(score_dir).glob("*.json"))[0]
    data = json.loads(path.read_text(encoding="utf-8"))
    modes = data["summary"]["modes"] if "summary" in data else data["modes"]
    print(f"== {path}")
    for mode_name, mode in modes.items():
        print(f"--- mode: {mode_name}")
        for fam in mode["families"]:
            print(
                f"  {fam['family']:<28} TP {fam['tp']:>3}  FP {fam['fp']:>3}  "
                f"FN {fam['fn']:>3}  P {fam['precision']:.4f}  "
                f"R {fam['recall']:.4f}  F1 {fam['f1']:.4f}"
            )
        agg = mode["aggregate"]
        print(
            f"  {'AGGREGATE':<28} TP {agg['tp']:>3}  FP {agg['fp']:>3}  "
            f"FN {agg['fn']:>3}  P {agg['precision']:.4f}  "
            f"R {agg['recall']:.4f}  F1 {agg['f1']:.4f}"
        )


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        show(arg)
