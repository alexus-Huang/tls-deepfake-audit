import json
import socket
import time
from datetime import datetime, timedelta, timezone
from traceback import TracebackException
from types import SimpleNamespace as NS

import pytest

import tlsaudit.scanner as scanner_module
from tlsaudit.scanner import (
    MAX_DNS_WORKERS, TimingObserver, empty_record, record_from_result,
    resolve_hosts, resolve_one, scan_domains, validity_days,
)


def test_validity_days_90():
    assert validity_days("2026-09-26T00:00:00+00:00", "2026-12-25T00:00:00+00:00") == 90


def _fake(scan_result, trace=None):
    return NS(
        server_location=NS(hostname="example.com"),
        connectivity_status=NS(name="COMPLETED"),
        scan_status=NS(name="COMPLETED"),
        scan_result=scan_result,
        connectivity_error_trace=trace,
    )


def test_unreachable_host_recorded_as_data():
    rec = record_from_result(_fake(None))
    assert rec["domain"] == "example.com"
    assert rec["issuer"] is None and rec["tls13_accepted_ciphers"] is None


def test_error_reason_is_recorded():
    trace = TracebackException.from_exception(RuntimeError("Connection to the server timed out"))
    rec = record_from_result(_fake(None, trace))
    assert "timed out" in rec["error"] and rec["error"].startswith("RuntimeError")


def test_successful_scan_fields():
    start = datetime(2026, 9, 26, tzinfo=timezone.utc)
    leaf = NS(
        issuer=NS(rfc4514_string=lambda: "CN=Test CA"),
        not_valid_before_utc=start,
        not_valid_after_utc=start + timedelta(days=90),
    )
    sr = NS(
        tls_1_3_cipher_suites=NS(status=NS(name="COMPLETED"), result=NS(accepted_cipher_suites=[
            NS(cipher_suite=NS(name="TLS_AES_128_GCM_SHA256"))])),
        certificate_info=NS(result=NS(certificate_deployments=[
            NS(received_certificate_chain=[leaf])])),
    )
    rec = record_from_result(_fake(sr))
    assert rec["tls13_accepted_ciphers"] == ["TLS_AES_128_GCM_SHA256"]
    assert rec["issuer"] == "CN=Test CA"
    assert rec["validity_days"] == 90


def test_empty_record_has_no_measurements():
    rec = empty_record("x.com", "DNS_FAILED", "NOT_STARTED")
    assert rec["connectivity_status"] == "DNS_FAILED"
    assert rec["issuer"] is None and rec["validity_days"] is None
    assert rec["dns_s"] is None and rec["elapsed_s"] is None and rec["probe_done_s"] is None


def test_tls12_fields_recorded():
    names12 = ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]
    sr = NS(
        tls_1_3_cipher_suites=NS(status=NS(name="COMPLETED"), result=NS(accepted_cipher_suites=[
            NS(cipher_suite=NS(name="TLS_AES_128_GCM_SHA256"))])),
        tls_1_2_cipher_suites=NS(status=NS(name="COMPLETED"), result=NS(accepted_cipher_suites=[
            NS(cipher_suite=NS(name=n)) for n in names12])),
        certificate_info=NS(result=None),
    )
    rec = record_from_result(_fake(sr))
    assert rec["tls12_accepted_ciphers"] == names12
    assert rec["tls12_status"] == "COMPLETED" and rec["tls13_status"] == "COMPLETED"


def test_unscheduled_tls12_is_none():
    sr = NS(
        tls_1_3_cipher_suites=NS(status=NS(name="COMPLETED"), result=NS(accepted_cipher_suites=[])),
        tls_1_2_cipher_suites=NS(status=NS(name="NOT_SCHEDULED"), result=None),
        certificate_info=NS(result=None),
    )
    rec = record_from_result(_fake(sr))
    assert rec["tls12_accepted_ciphers"] is None
    assert rec["tls12_status"] == "NOT_SCHEDULED"
    assert rec["tls13_accepted_ciphers"] == []


def test_resolve_one_prefers_ipv4(monkeypatch):
    infos = [(socket.AF_INET6, 0, 0, "", ("2001:db8::1", 443, 0, 0)),
             (socket.AF_INET, 0, 0, "", ("192.0.2.7", 443))]
    monkeypatch.setattr(scanner_module.socket, "getaddrinfo", lambda *a, **k: infos)
    ip, secs, finished = resolve_one("a.com")
    assert ip == "192.0.2.7" and secs >= 0 and finished > 0


def test_resolve_one_failure_returns_none(monkeypatch):
    def boom(*a, **k):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(scanner_module.socket, "getaddrinfo", boom)
    assert resolve_one("nope.example")[0] is None


def test_resolve_hosts_keeps_every_domain(monkeypatch):
    monkeypatch.setattr(scanner_module, "resolve_one", lambda d, port=443: (f"ip-{d}", 0.0, 0.0))
    assert set(resolve_hosts(["a.com", "b.com", "c.com"], workers=3)) == {"a.com", "b.com", "c.com"}


def test_dns_failure_recorded_not_crash(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_module, "resolve_one",
                        lambda d, port=443: (None, 0.2, time.perf_counter()))

    def no_scanner(*a, **k):
        raise AssertionError("no host resolved, so no scan should start")
    monkeypatch.setattr(scanner_module, "Scanner", no_scanner)
    out = tmp_path / "out.jsonl"
    timing = scan_domains(["nope.example"], out)
    rec = json.loads(out.read_text().splitlines()[0])
    assert rec["domain"] == "nope.example" and rec["connectivity_status"] == "DNS_FAILED"
    assert rec["dns_s"] == 0.2 and rec["elapsed_s"] is not None
    assert "DNS" in rec["error"] and "dns_phase_s" in timing


def test_scan_passes_resolved_ip_limits_and_timing(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_module, "resolve_one",
                        lambda d, port=443: ("192.0.2.1", 0.05, time.perf_counter()))
    seen = {}

    class FakeScanner:
        def __init__(self, **kwargs):
            seen["kwargs"] = kwargs

        def queue_scans(self, requests):
            seen["requests"] = list(requests)

        def get_results(self):
            for req in seen["requests"]:
                yield NS(server_location=req.server_location,
                         connectivity_status=NS(name="COMPLETED"),
                         scan_status=NS(name="COMPLETED"),
                         scan_result=None, connectivity_error_trace=None)

    monkeypatch.setattr(scanner_module, "Scanner", FakeScanner)
    out = tmp_path / "out.jsonl"
    timing = scan_domains(["a.com", "b.com"], out)
    kw = seen["kwargs"]
    assert kw["per_server_concurrent_connections_limit"] == 2
    assert kw["concurrent_server_scans_limit"] == 5
    assert isinstance(kw["observers"][0], TimingObserver)
    assert [r.server_location.ip_address for r in seen["requests"]] == ["192.0.2.1"] * 2
    recs = [json.loads(line) for line in out.read_text().splitlines()]
    assert {r["domain"] for r in recs} == {"a.com", "b.com"}
    assert all(r["dns_s"] == 0.05 and r["elapsed_s"] is not None for r in recs)
    assert timing["dns_phase_s"] >= 0


def test_non_hostname_rejected_before_any_lookup(tmp_path, monkeypatch):
    def no_lookup(*a, **k):
        raise AssertionError("must not look anything up")
    monkeypatch.setattr(scanner_module, "resolve_one", no_lookup)
    with pytest.raises(ValueError):
        scan_domains(["http://x.com"], tmp_path / "o.jsonl")


@pytest.mark.parametrize("workers", [0, MAX_DNS_WORKERS + 1])
def test_dns_workers_range(tmp_path, workers):
    with pytest.raises(ValueError):
        scan_domains(["a.com"], tmp_path / "o.jsonl", dns_workers=workers)


def test_timing_observer_records_probe_times():
    obs = TimingObserver(time.perf_counter())
    req = NS(server_location=NS(hostname="a.com"))
    obs.server_connectivity_test_completed(req, None)
    obs.server_connectivity_test_error(NS(server_location=NS(hostname="b.com")), None)
    assert set(obs.probe_done) == {"a.com", "b.com"} and obs.probe_done["a.com"] >= 0