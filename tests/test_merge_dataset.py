import csv
import json
import pytest
from tlsaudit.merge_dataset import latest_run, merge, sha256_of

def _make_run(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    recs = [
        {"domain": "a.com", "connectivity_status": "COMPLETED", "scan_status": "COMPLETED",
         "scanned_at": "t", "tls13_status": "COMPLETED", "tls13_accepted_ciphers": ["X", "Y"],
         "tls12_status": "COMPLETED", "tls12_accepted_ciphers": [],
         "issuer": "CN=I", "not_before": "n1", "not_after": "n2", "validity_days": 90},
        {"domain": "b.com", "connectivity_status": "DNS_FAILED", "scan_status": "NOT_STARTED",
         "scanned_at": "t", "tls13_status": None, "tls13_accepted_ciphers": None,
         "tls12_status": None, "tls12_accepted_ciphers": None,
         "issuer": None, "not_before": None, "not_after": None, "validity_days": None},
    ]
    (run / "results.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    (run / "run.json").write_text(json.dumps({"excluded_domains": ["c.gov"]}))
    ds = tmp_path / "ds.csv"
    ds.write_text("category,original_rank,domain\nweb,1,A.com\nweb,2,b.com\ngov,3,c.gov\nweb,4,d.com\n")
    return run, ds

def _read(run):
    with open(run / "merged.csv", newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def test_merge_keeps_every_dataset_row_and_column(tmp_path):
    run, ds = _make_run(tmp_path)
    s = merge(run, ds)
    rows = _read(run)
    assert [r["domain"] for r in rows] == ["A.com", "b.com", "c.gov", "d.com"]
    assert [r["category"] for r in rows] == ["web", "web", "gov", "web"]
    assert [r["outcome"] for r in rows] == ["COMPLETED", "DNS_FAILED", "EXCLUDED", "NOT_SCANNED"]
    assert s["dataset_rows"] == 4
    assert s["outcomes"] == {"COMPLETED": 1, "DNS_FAILED": 1, "EXCLUDED": 1, "NOT_SCANNED": 1}

def test_cipher_lists_joined_and_counted(tmp_path):
    run, ds = _make_run(tmp_path)
    merge(run, ds)
    rows = {r["domain"]: r for r in _read(run)}
    assert rows["A.com"]["tls13_ciphers"] == "X;Y" and rows["A.com"]["tls13_count"] == "2"
    assert rows["A.com"]["tls12_count"] == "0"      # scanned, none accepted
    assert rows["b.com"]["tls12_count"] == ""       # not scanned: blank, not 0

def test_dataset_copy_and_hash_saved(tmp_path):
    run, ds = _make_run(tmp_path)
    s = merge(run, ds)
    assert (run / "input_ds.csv").read_bytes() == ds.read_bytes()
    assert s["dataset_sha256"] == sha256_of(ds)
    saved = json.loads((run / "merged_summary.json").read_text())
    assert saved["outcomes_by_category"]["gov"] == {"EXCLUDED": 1}

def test_missing_domain_column_and_column_clash(tmp_path):
    run, ds = _make_run(tmp_path)
    with pytest.raises(ValueError):
        merge(run, ds, domain_col="host")
    bad = tmp_path / "bad.csv"
    bad.write_text("domain,outcome\na.com,keep\n")
    with pytest.raises(ValueError):
        merge(run, bad)

def test_latest_run_picks_newest_folder(tmp_path):
    for name in ["20261108-100000_a", "20261115-090000_b"]:
        d = tmp_path / name
        d.mkdir()
        (d / "results.jsonl").write_text("")
    assert latest_run(tmp_path).name == "20261115-090000_b"
    with pytest.raises(FileNotFoundError):
        latest_run(tmp_path / "nope")