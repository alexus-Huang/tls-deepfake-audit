"""Load every saved run into pandas for comparing runs, plotting, and analysis.

    from tlsaudit.runs_data import load_runs
    df = load_runs()          # every row of every run's results.csv; 'run' says which run

Run `python -m tlsaudit.runs_data` for a quick comparison printout.
"""
import json
from pathlib import Path

import pandas as pd

from .runner import RUNS_DIR


def load_runs(runs_dir=RUNS_DIR, name_contains=""):
    """All rows of every run's results.csv in one DataFrame (column 'run' says which run)."""
    frames = [pd.read_csv(p) for p in sorted(Path(runs_dir).glob("*/results.csv"))
              if name_contains in p.parent.name]
    if not frames:
        raise FileNotFoundError(f"no results.csv files in {runs_dir}")
    return pd.concat(frames, ignore_index=True)


def load_run_settings(runs_dir=RUNS_DIR, name_contains=""):
    """One row per run from run.json: timeout, TLS 1.2 on/off, parallelism, duration, machine."""
    rows = []
    for p in sorted(Path(runs_dir).glob("*/run.json")):
        if name_contains in p.parent.name and (p.parent / "results.csv").exists():
            info = json.loads(p.read_text(encoding="utf-8"))
            flat = {k: v for k, v in info.items() if not isinstance(v, (dict, list))}
            rows.append({"run": p.parent.name, **flat})
    return pd.DataFrame(rows)


def outcome_changes(df):
    """Hosts whose outcome differs between runs. Rows are hosts, columns are runs."""
    table = df.pivot_table(index="domain", columns="run", values="outcome", aggfunc="first")
    return table[table.nunique(axis=1) > 1]


def slowest_hosts(df, n=10):
    """The n slowest hosts in each run by elapsed_s (see the note in scanner.py)."""
    d = df.dropna(subset=["elapsed_s"]).sort_values(["run", "elapsed_s"], ascending=[True, False])
    return d.groupby("run").head(n)[["run", "domain", "outcome", "dns_s", "probe_done_s", "elapsed_s"]]


def suite_counts(df, version="tls12"):
    """Hosts accepting each suite. Pass the rows of ONE run, or hosts are counted once per run."""
    col = f"{version}_ciphers"
    s = df[col].dropna().astype(str)
    s = s[s != ""]
    counts = s.str.split(";").explode().value_counts()
    return pd.DataFrame({"hosts": counts, "percent_of_hosts": (100 * counts / len(s)).round(1)})


def main():
    df = load_runs()
    settings = load_run_settings()
    wanted = ["run", "network", "domains_scanned", "timeout_seconds", "tls12_enabled",
              "parallel_hosts", "dns_phase_seconds", "duration_seconds"]
    print(settings[[c for c in wanted if c in settings]].to_string(index=False))
    print()
    print(pd.crosstab(df["run"], df["outcome"]))
    changes = outcome_changes(df)
    print(f"\n{len(changes)} host(s) changed outcome between runs")
    if len(changes):
        print(changes.to_string())
    print("\nSlowest hosts per run (5):")
    print(slowest_hosts(df, 5).to_string(index=False))


if __name__ == "__main__":
    main()