"""Join one run's results with the dataset's own columns and save everything together.

Writes into the run folder:
  merged.csv           one row per dataset row, in the dataset's order: the dataset's own
                       columns (category, original_rank, ...) plus the scan results
  merged_summary.json  outcome counts (overall and per category) and the dataset's SHA-256
  input_<dataset>      a copy of the dataset file used for this run
"""
import argparse
import csv
import hashlib
import json
import shutil
import sys
from collections import Counter
from pathlib import Path
from .dataset import normalize_domain
from .runner import RUNS_DIR

RESULT_COLUMNS = [
    "outcome", "scan_status", "scanned_at",
    "tls13_status", "tls13_count", "tls13_ciphers",
    "tls12_status", "tls12_count", "tls12_ciphers",
    "issuer", "not_before", "not_after", "validity_days",
]


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def latest_run(runs_dir=RUNS_DIR):
    found = sorted(Path(runs_dir).glob("*/results.jsonl"))
    if not found:
        raise FileNotFoundError(f"no saved runs in {runs_dir}")
    return found[-1].parent

def read_results(run_dir):
    out = {}
    path = Path(run_dir) / "results.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            out[rec["domain"]] = rec
    return out

def _suites(value):
    """(count, 'A;B') for a cipher list, or ('', '') when the scan returned no list."""
    if isinstance(value, list):
        return len(value), ";".join(value)
    return "", ""

def result_columns(rec, excluded):
    """Result columns for one dataset row. rec is the scan record, or None if not scanned."""
    if rec is None:
        return {"outcome": "EXCLUDED" if excluded else "NOT_SCANNED"}
    n13, s13 = _suites(rec.get("tls13_accepted_ciphers"))
    n12, s12 = _suites(rec.get("tls12_accepted_ciphers"))
    return {
        "outcome": rec.get("connectivity_status"),
        "scan_status": rec.get("scan_status"),
        "scanned_at": rec.get("scanned_at"),
        "tls13_status": rec.get("tls13_status"),
        "tls13_count": n13, "tls13_ciphers": s13,
        "tls12_status": rec.get("tls12_status"),
        "tls12_count": n12, "tls12_ciphers": s12,
        "issuer": rec.get("issuer"),
        "not_before": rec.get("not_before"),
        "not_after": rec.get("not_after"),
        "validity_days": rec.get("validity_days"),
    }

def merge(run_dir, dataset_path, domain_col="domain"):
    run_dir, dataset_path = Path(run_dir), Path(dataset_path)
    results = read_results(run_dir)
    info = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    excluded = set(info.get("excluded_domains", []))

    with open(dataset_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = list(reader.fieldnames or [])
        if domain_col not in fields:
            raise ValueError(f"column {domain_col!r} not found; columns are {fields}")
        clash = set(fields) & set(RESULT_COLUMNS)
        if clash:
            raise ValueError(f"dataset already has column(s) named like result columns: {sorted(clash)}")
        rows = list(reader)

    merged = []
    for row in rows:
        domain = normalize_domain(row[domain_col])
        row = dict(row)
        row.update(result_columns(results.get(domain), domain in excluded))
        merged.append(row)

    with open(run_dir / "merged.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fields + RESULT_COLUMNS, restval="")
        writer.writeheader()
        writer.writerows(merged)

    by_category = {}
    if "category" in fields:
        for r in merged:
            by_category.setdefault(r["category"], Counter())[r["outcome"]] += 1
    shutil.copy2(dataset_path, run_dir / f"input_{dataset_path.name}")
    summary = {
        "run_folder": run_dir.name,
        "dataset_file": dataset_path.name,
        "dataset_sha256": sha256_of(dataset_path),
        "dataset_rows": len(rows),
        "outcomes": dict(Counter(r["outcome"] for r in merged)),
        "outcomes_by_category": {k: dict(v) for k, v in by_category.items()},
    }
    (run_dir / "merged_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary

def main(argv=None):
    p = argparse.ArgumentParser(description="Merge a run's results with its dataset file.")
    p.add_argument("--dataset", required=True, help="the dataset csv used for the run")
    p.add_argument("--run", default=None, help="run folder (default: the latest run)")
    p.add_argument("--domain-col", default="domain", help="name of the domain column")
    args = p.parse_args(argv)
    run_dir = Path(args.run) if args.run else latest_run()
    print("Using run folder:", run_dir)
    summary = merge(run_dir, args.dataset, args.domain_col)
    print(f"{summary['dataset_rows']} dataset rows -> {run_dir / 'merged.csv'}")
    print("Outcomes:", summary["outcomes"])
    for cat, counts in summary["outcomes_by_category"].items():
        print(f"  {cat}: {counts}")
    print("Dataset SHA-256:", summary["dataset_sha256"])
    return 0

if __name__ == "__main__":
    sys.exit(main())