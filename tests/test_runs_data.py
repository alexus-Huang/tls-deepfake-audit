import json

import pandas as pd
import pytest

from tlsaudit.runs_data import (
    load_run_settings, load_runs, outcome_changes, slowest_hosts, suite_counts,
)


def _make_run(root, name, rows, settings=None):
    d = root / name
    d.mkdir(parents=True)
    pd.DataFrame(rows).to_csv(d / "results.csv", index=False)
    (d / "run.json").write_text(json.dumps(settings or {"duration_seconds": 10, "status_counts": {"A": 1}}))


def _rows(run, outcomes, elapsed):
    return [{"run": run, "domain": f"h{i}.com", "outcome": o, "elapsed_s": e,
             "dns_s": 0.1, "probe_done_s": 1.0}
            for i, (o, e) in enumerate(zip(outcomes, elapsed))]


def test_load_runs_combines_and_filters(tmp_path):
    _make_run(tmp_path, "r1_a", _rows("r1_a", ["COMPLETED"], [1.0]))
    _make_run(tmp_path, "r2_b", _rows("r2_b", ["ERROR"], [2.0]))
    assert set(load_runs(tmp_path)["run"]) == {"r1_a", "r2_b"}
    assert set(load_runs(tmp_path, "r2")["run"]) == {"r2_b"}
    with pytest.raises(FileNotFoundError):
        load_runs(tmp_path / "nope")
    assert list(load_run_settings(tmp_path)["run"]) == ["r1_a", "r2_b"]


def test_outcome_changes_flags_only_changed_hosts(tmp_path):
    _make_run(tmp_path, "r1", _rows("r1", ["COMPLETED", "DNS_FAILED"], [1, 2]))
    _make_run(tmp_path, "r2", _rows("r2", ["ERROR", "DNS_FAILED"], [1, 2]))
    ch = outcome_changes(load_runs(tmp_path))
    assert list(ch.index) == ["h0.com"]
    assert ch.loc["h0.com", "r1"] == "COMPLETED" and ch.loc["h0.com", "r2"] == "ERROR"


def test_slowest_hosts_orders_within_each_run(tmp_path):
    _make_run(tmp_path, "r1", _rows("r1", ["COMPLETED"] * 3, [5.0, 90.0, 20.0]))
    top = slowest_hosts(load_runs(tmp_path), n=2)
    assert list(top["domain"]) == ["h1.com", "h2.com"]


def test_suite_counts_counts_hosts_not_suites():
    df = pd.DataFrame({"tls12_ciphers": ["A;B", "A", "", None]})
    out = suite_counts(df, "tls12")
    assert out.loc["A", "hosts"] == 2 and out.loc["B", "hosts"] == 1
    assert out.loc["A", "percent_of_hosts"] == 100.0