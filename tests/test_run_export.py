import csv
import json

from tlsaudit.run_export import (
    backfill, issuer_org, read_extra_columns, result_row, write_run_csv,
)


def _rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def test_issuer_org_handles_escaped_commas():
    assert issuer_org("CN=WE2,O=Google Trust Services,C=US") == "Google Trust Services"
    assert issuer_org("CN=X,OU=http://a.b/,O=GoDaddy.com\\, Inc.,L=S,C=US") == "GoDaddy.com, Inc."
    assert issuer_org("CN=NoOrg") is None and issuer_org(None) is None


def test_result_row_blank_vs_zero_and_labels():
    rec = {"connectivity_status": "COMPLETED", "tls13_accepted_ciphers": ["A", "B"],
           "tls12_accepted_ciphers": [], "issuer": "CN=I,O=Org,C=US"}
    row = result_row(rec)
    assert row["tls13_count"] == 2 and row["tls13_ciphers"] == "A;B"
    assert row["tls12_count"] == 0 and row["issuer_org"] == "Org"
    assert result_row({"connectivity_status": "DNS_FAILED"})["tls12_count"] == ""
    assert result_row(None, excluded=True) == {"outcome": "EXCLUDED"}
    assert result_row(None) == {"outcome": "NOT_SCANNED"}


def test_read_extra_columns_needs_a_domain_header(tmp_path):
    with_header = tmp_path / "a.csv"
    with_header.write_text("category,original_rank,domain\nweb,1,A.com\nweb,2,b.com\n")
    cols, extras = read_extra_columns(with_header)
    assert cols == ["category", "original_rank"] and extras["a.com"] == {"category": "web", "original_rank": "1"}
    tranco = tmp_path / "t.csv"
    tranco.write_text("1,google.com\n2,facebook.com\n")
    assert read_extra_columns(tranco) == ([], {})
    plain = tmp_path / "p.txt"
    plain.write_text("a.com\nb.com\n")
    assert read_extra_columns(plain) == ([], {})


def test_write_run_csv_columns_order_and_clash(tmp_path):
    (tmp_path / "results.jsonl").write_text(json.dumps(
        {"domain": "a.com", "connectivity_status": "COMPLETED", "elapsed_s": 2.5, "dns_s": 0.1}) + "\n")
    out = write_run_csv(tmp_path, ["a.com"], ["x.gov"], "run1",
                        extra_columns=["category", "outcome"],
                        extras={"a.com": {"category": "web", "outcome": "mine"}})
    rows = _rows(out)
    assert list(rows[0])[:5] == ["run", "domain", "category", "input_outcome", "outcome"]
    assert rows[0]["input_outcome"] == "mine" and rows[0]["outcome"] == "COMPLETED"
    assert rows[1]["domain"] == "x.gov" and rows[1]["outcome"] == "EXCLUDED"


def test_backfill_creates_csv_for_old_runs_only(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "ds.csv").write_text("category,domain\nweb,a.com\ngov,b.gov\n")
    old = tmp_path / "runs" / "20261115-184608_old"
    old.mkdir(parents=True)
    (old / "results.jsonl").write_text(json.dumps({"domain": "a.com", "connectivity_status": "COMPLETED"}) + "\n")
    (old / "run.json").write_text(json.dumps({"dataset_file": "ds.csv", "excluded_domains": ["b.gov"], "skip": 0}))
    done = tmp_path / "runs" / "20261116-000000_new"
    done.mkdir()
    (done / "results.jsonl").write_text("")
    (done / "run.json").write_text("{}")
    (done / "results.csv").write_text("keep me")
    made = backfill(tmp_path / "runs", raw)
    assert [p.parent.name for p in made] == ["20261115-184608_old"]
    assert [(r["domain"], r["category"], r["outcome"]) for r in _rows(old / "results.csv")] == [
        ("a.com", "web", "COMPLETED"), ("b.gov", "gov", "EXCLUDED")]
    assert (done / "results.csv").read_text() == "keep me"