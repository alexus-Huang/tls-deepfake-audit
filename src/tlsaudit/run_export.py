"""Write each run's results as one flat CSV (results.csv), ready for pandas, Excel, or matplotlib.

One row per host in the run: the dataset's own columns (category, rank, ...) when the input
file has a header with a 'domain' column, then the scan results.
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

from .dataset import normalize_domain

RESULT_COLUMNS = [
    "outcome", "error", "dns_s", "probe_done_s", "elapsed_s", "scan_status", "scanned_at",
    "tls13_status", "tls13_count", "tls13_ciphers",
    "tls12_status", "tls12_count", "tls12_ciphers",
    "issuer", "issuer_org", "not_before", "not_after", "validity_days",
]
BASE_COLUMNS = ["run", "domain"]
_ORG_RE = re.compile(r"(?:^|,)O=((?:\\,|[^,])*)")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def issuer_org(issuer):
    """The organisation (O=) part of an issuer string, or None."""
    if not issuer:
        return None
    m = _ORG_RE.search(issuer)
    return m.group(1).replace("\\,", ",") if m else None


def _suites(value):
    """(count, 'A;B') for a cipher list, or ('', '') when the scan returned no list."""
    if isinstance(value, list):
        return len(value), ";".join(value)
    return "", ""


def result_row(rec, excluded=False):
    """Result columns for one host. rec is its scan record, or None if it was not scanned."""
    if rec is None:
        return {"outcome": "EXCLUDED" if excluded else "NOT_SCANNED"}
    n13, s13 = _suites(rec.get("tls13_accepted_ciphers"))
    n12, s12 = _suites(rec.get("tls12_accepted_ciphers"))
    return {
        "outcome": rec.get("connectivity_status"),
        "error": rec.get("error"),
        "dns_s": rec.get("dns_s"),
        "probe_done_s": rec.get("probe_done_s"),
        "elapsed_s": rec.get("elapsed_s"),
        "scan_status": rec.get("scan_status"),
        "scanned_at": rec.get("scanned_at"),
        "tls13_status": rec.get("tls13_status"),
        "tls13_count": n13, "tls13_ciphers": s13,
        "tls12_status": rec.get("tls12_status"),
        "tls12_count": n12, "tls12_ciphers": s12,
        "issuer": rec.get("issuer"),
        "issuer_org": issuer_org(rec.get("issuer")),
        "not_before": rec.get("not_before"),
        "not_after": rec.get("not_after"),
        "validity_days": rec.get("validity_days"),
    }


def read_extra_columns(path, domain_col="domain"):
    """The extra columns of a dataset file that has a header row with a domain column.

    Returns (columns, {domain: {column: value}}). A plain domain list, or a file without
    a 'domain' header (like the Tranco download), gives ([], {}).
    """
    with open(path, newline="", encoding="utf-8-sig", errors="ignore") as f:
        reader = csv.DictReader(f)
        names = reader.fieldnames or []
        col = next((n for n in names if n.strip().lower() == domain_col), None)
        if col is None:
            return [], {}
        extras = {}
        for row in reader:
            d = normalize_domain(row.get(col))
            if d and d not in extras:
                extras[d] = {k: v for k, v in row.items() if k != col and k is not None}
        return [n for n in names if n != col], extras


def read_results(run_dir):
    out = {}
    path = Path(run_dir) / "results.jsonl"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                out[rec["domain"]] = rec
    return out


def write_run_csv(run_dir, domains, excluded, run_name, extra_columns=(), extras=None):
    """Write results.csv in run_dir: one row per scanned domain, then one per excluded name."""
    run_dir = Path(run_dir)
    extras = extras or {}
    results = read_results(run_dir)
    reserved = set(BASE_COLUMNS) | set(RESULT_COLUMNS)
    names = {c: (f"input_{c}" if c in reserved else c) for c in extra_columns}
    columns = BASE_COLUMNS + list(names.values()) + RESULT_COLUMNS
    out = run_dir / "results.csv"
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=columns, restval="")
        writer.writeheader()
        for domain, is_excluded in [(d, False) for d in domains] + [(d, True) for d in excluded]:
            row = {"run": run_name, "domain": domain}
            for old, new in names.items():
                row[new] = extras.get(domain, {}).get(old, "")
            row.update(result_row(results.get(domain), is_excluded))
            writer.writerow(row)
    return out


def backfill(runs_dir, raw_dir):
    """Create results.csv for older runs that only have results.jsonl and run.json."""
    made = []
    for run_json in sorted(Path(runs_dir).glob("*/run.json")):
        run_dir = run_json.parent
        if (run_dir / "results.csv").exists() or not (run_dir / "results.jsonl").exists():
            continue
        info = json.loads(run_json.read_text(encoding="utf-8"))
        dataset = Path(raw_dir) / info.get("dataset_file", "")
        columns, extras = read_extra_columns(dataset) if dataset.is_file() else ([], {})
        domains = list(read_results(run_dir))
        excluded = info.get("excluded_domains", []) if info.get("skip", 0) == 0 else []
        made.append(write_run_csv(run_dir, domains, excluded, run_dir.name, columns, extras))
    return made


def main(argv=None):
    p = argparse.ArgumentParser(description="Create results.csv for older runs that lack one.")
    p.add_argument("--runs", default="data/results/runs")
    p.add_argument("--raw", default="data/raw")
    args = p.parse_args(argv)
    made = backfill(args.runs, args.raw)
    for path in made:
        print("wrote", path)
    print(len(made), "results.csv file(s) created")
    return 0


if __name__ == "__main__":
    sys.exit(main())