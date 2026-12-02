import csv
import json
from datetime import datetime

import pytest

import tlsaudit.runner as runner


def _domains_file(tmp_path):
    f = tmp_path / "d.txt"
    f.write_text("a.com\nb.com\nbad url\n")
    return f


def _fake_scan(seen):
    def fake_scan(domains, out_path, cfg, include_tls12=False, dns_workers=10):
        seen.update(domains=domains, timeout=cfg.connect_timeout, tls12=include_tls12,
                    parallel=cfg.parallel_hosts, conns=cfg.connections_per_host,
                    dns_workers=dns_workers)
        with open(out_path, "w") as f:
            for d in domains:
                f.write(json.dumps({"domain": d, "connectivity_status": "COMPLETED",
                                    "elapsed_s": 1.5}) + "\n")
        return {"dns_phase_s": 0.4}
    return fake_scan


def test_cancelled_run_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr("builtins.input", lambda _: "no")

    def boom(*a, **k):
        raise AssertionError("scan must not run")
    monkeypatch.setattr(runner, "scan_domains", boom)
    code = runner.main(["--domains", str(_domains_file(tmp_path)), "--network", "test"])
    assert code == 0 and not (tmp_path / "runs").exists()


@pytest.mark.parametrize("flags", [
    ["--timeout", "60"], ["--parallel", "6"], ["--parallel", "0"],
    ["--conns", "3"], ["--dns-workers", "0"], ["--dns-workers", "99"],
])
def test_values_above_ceilings_rejected(tmp_path, flags):
    with pytest.raises(SystemExit):
        runner.main(["--domains", str(_domains_file(tmp_path)), "--network", "t", *flags])


def test_run_saves_record_and_csv(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RUNS_DIR", tmp_path / "runs")
    seen = {}
    monkeypatch.setattr(runner, "scan_domains", _fake_scan(seen))
    code = runner.main(["--domains", str(_domains_file(tmp_path)), "--network", "ResWiFi",
                        "--timeout", "3", "--tls12", "--label", "t", "--yes",
                        "--exclude", str(tmp_path / "none.txt")])
    assert code == 0
    run_dir = next((tmp_path / "runs").iterdir())
    info = json.loads((run_dir / "run.json").read_text())
    assert seen["domains"] == ["a.com", "b.com"] and seen["timeout"] == 3 and seen["tls12"]
    assert info["network"] == "ResWiFi" and info["domains_scanned"] == 2
    assert info["status_counts"] == {"COMPLETED": 2} and info["rejected_lines"] == 1
    assert info["parallel_hosts"] == 5 and info["dns_phase_seconds"] == 0.4
    assert info["dataset_sha256"] and info["cpu_count"] and info["results_csv"] == "results.csv"
    assert (run_dir / "input_d.txt").exists()
    rows = list(csv.DictReader(open(run_dir / "results.csv", encoding="utf-8-sig")))
    assert [r["domain"] for r in rows] == ["a.com", "b.com"]
    assert rows[0]["run"] == run_dir.name and rows[0]["elapsed_s"] == "1.5"


def test_dataset_columns_and_excluded_rows_in_csv(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr(runner, "scan_domains", _fake_scan({}))
    ds = tmp_path / "ds.csv"
    ds.write_text("category,original_rank,domain\nweb,1,a.com\ngov,2,b.gov\nweb,3,c.com\n")
    ex = tmp_path / "ex.txt"
    ex.write_text(".gov\n")
    runner.main(["--domains", str(ds), "--network", "t", "--exclude", str(ex), "--yes"])
    run_dir = next((tmp_path / "runs").iterdir())
    rows = list(csv.DictReader(open(run_dir / "results.csv", encoding="utf-8-sig")))
    assert [(r["domain"], r["category"], r["outcome"]) for r in rows] == [
        ("a.com", "web", "COMPLETED"), ("c.com", "web", "COMPLETED"), ("b.gov", "gov", "EXCLUDED")]
    info = json.loads((run_dir / "run.json").read_text())
    assert info["excluded_domains"] == ["b.gov"] and info["exclude_file"] == "ex.txt"


def test_lower_limits_are_passed_through(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RUNS_DIR", tmp_path / "runs")
    seen = {}
    monkeypatch.setattr(runner, "scan_domains", _fake_scan(seen))
    runner.main(["--domains", str(_domains_file(tmp_path)), "--network", "t", "--parallel", "2",
                 "--conns", "1", "--dns-workers", "4", "--yes"])
    assert (seen["parallel"], seen["conns"], seen["dns_workers"]) == (2, 1, 4)


def test_count_field(tmp_path):
    f = tmp_path / "r.jsonl"
    f.write_text('{"a": "X"}\n{"a": "X"}\n{"a": null}\n{}\n')
    assert runner.count_field(f, "a") == {"X": 2, "NONE": 2}


def test_run_folder_name_is_filesystem_safe():
    assert runner.run_folder_name("tls12 / 3s!", datetime(2026, 11, 3, 10, 5, 9)) == "20261103-100509_tls12---3s-"