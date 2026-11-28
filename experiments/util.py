"""CSV plumbing for the experiment scripts."""

import csv
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
FIGURES = ROOT / "figures"


def write_csv(name, rows, fieldnames=None):
    RESULTS.mkdir(exist_ok=True)
    path = RESULTS / name
    if not rows:
        raise ValueError(f"refusing to write empty {name}")
    fieldnames = fieldnames or list(rows[0].keys())
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def summary_row(label, values_by_metric, extra=None):
    """Collapse per-seed lists into mean / ci95 columns."""
    from bci_testbed.metrics import mean_ci95

    row = dict(extra or {})
    row["condition"] = label
    for metric, values in values_by_metric.items():
        mean, ci = mean_ci95(values)
        row[f"{metric}_mean"] = round(mean, 6)
        row[f"{metric}_ci95"] = round(ci, 6)
    row["n_seeds"] = len(next(iter(values_by_metric.values()))) if values_by_metric else 0
    return row
