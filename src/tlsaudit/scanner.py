"""SSLyze scanner: certificate info + TLS 1.3 + TLS 1.2 cipher suites, with DNS resolution and timing.
"""
import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from sslyze import Scanner, ServerNetworkLocation, ServerScanRequest
from sslyze.scanner.scanner_observer import ScannerObserver

from .config import ScanConfig
from .scan_settings import build_network_config, scan_commands, scanner_kwargs

DEFAULT_DNS_WORKERS = 10
MAX_DNS_WORKERS = 20


def _utc(cert, field):
    """Certificate dates: newer cryptography has *_utc attributes."""
    value = getattr(cert, field + "_utc", None) or getattr(cert, field)
    return value.isoformat()


def validity_days(not_before_iso, not_after_iso):
    """Certificate lifetime in whole days."""
    start = datetime.fromisoformat(not_before_iso)
    end = datetime.fromisoformat(not_after_iso)
    return (end - start).days


def empty_record(domain, connectivity_status, scan_status):
    """A record with every measurement empty. Used for failures."""
    return {
        "domain": domain,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "connectivity_status": connectivity_status,
        "scan_status": scan_status,
        "error": None,
        "dns_s": None,
        "probe_done_s": None,
        "elapsed_s": None,
        "tls13_status": None,
        "tls13_accepted_ciphers": None,
        "tls12_status": None,
        "tls12_accepted_ciphers": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "validity_days": None,
    }


def _accepted(attempt):
    """Accepted cipher names from a cipher-suite scan, or None if it has no result."""
    if attempt is None or attempt.result is None:
        return None
    return [c.cipher_suite.name for c in attempt.result.accepted_cipher_suites]


def _status(attempt):
    return getattr(getattr(attempt, "status", None), "name", None)


def record_from_result(result):
    """Turn one SSLyze result into a flat, JSON-friendly dict.

    Failures are recorded as data (status and error fields), never retried.
    """
    rec = empty_record(
        result.server_location.hostname,
        result.connectivity_status.name,
        result.scan_status.name,
    )
    trace = getattr(result, "connectivity_error_trace", None)
    if trace is not None:
        rec["error"] = "".join(trace.format_exception_only()).strip()
    if result.scan_result is None:       # host never answered properly
        return rec

    sr = result.scan_result
    t13 = getattr(sr, "tls_1_3_cipher_suites", None)
    t12 = getattr(sr, "tls_1_2_cipher_suites", None)
    rec["tls13_accepted_ciphers"] = _accepted(t13)
    rec["tls13_status"] = _status(t13)
    rec["tls12_accepted_ciphers"] = _accepted(t12)
    rec["tls12_status"] = _status(t12)

    cert_attempt = getattr(sr, "certificate_info", None)
    if (cert_attempt is not None and cert_attempt.result is not None
            and cert_attempt.result.certificate_deployments):
        leaf = cert_attempt.result.certificate_deployments[0].received_certificate_chain[0]
        rec["issuer"] = leaf.issuer.rfc4514_string()
        rec["not_before"] = _utc(leaf, "not_valid_before")
        rec["not_after"] = _utc(leaf, "not_valid_after")
        rec["validity_days"] = validity_days(rec["not_before"], rec["not_after"])
    return rec


def resolve_one(hostname, port=443):
    """Look up one name. Returns (ip or None, seconds taken, perf_counter when finished).

    Like SSLyze's own lookup, this prefers an IPv4 address when there is one.
    """
    start = time.perf_counter()
    ip = None
    try:
        infos = socket.getaddrinfo(hostname, port, socket.AF_UNSPEC, socket.IPPROTO_IP)
        ip = infos[0][4][0]
        for family, _, _, _, sockaddr in infos:
            if family == socket.AF_INET:
                ip = sockaddr[0]
                break
    except (OSError, IndexError, UnicodeError):
        ip = None
    end = time.perf_counter()
    return ip, end - start, end


def resolve_hosts(domains, workers=DEFAULT_DNS_WORKERS):
    """Resolve every name, `workers` at a time. Returns {domain: (ip, seconds, finished_at)}.

    These are lookups to your DNS resolver, not connections to the scanned hosts.
    """
    domains = list(domains)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return dict(zip(domains, pool.map(resolve_one, domains)))


class TimingObserver(ScannerObserver):
    """Records when SSLyze's first probe of each host finished."""

    def __init__(self, t0):
        self.t0 = t0
        self.probe_done = {}

    def _mark(self, server_scan_request):
        host = server_scan_request.server_location.hostname
        self.probe_done[host] = round(time.perf_counter() - self.t0, 2)

    def server_connectivity_test_completed(self, server_scan_request, connectivity_result):
        self._mark(server_scan_request)

    def server_connectivity_test_error(self, server_scan_request, connectivity_error):
        self._mark(server_scan_request)

    def server_scan_completed(self, server_scan_result):
        pass

    def all_server_scans_completed(self):
        pass


def scan_domains(domains, out_path, cfg=None, include_tls12=False, dns_workers=DEFAULT_DNS_WORKERS):
    """Scan plain hostnames (port 443 only) and append one JSON line per host.

    Names are validated first, then resolved in parallel, then scanned within the
    ScanConfig limits. Returns {"dns_phase_s": seconds spent resolving names}.
    """
    cfg = cfg or ScanConfig()
    if not 1 <= dns_workers <= MAX_DNS_WORKERS:
        raise ValueError(f"dns_workers must be 1..{MAX_DNS_WORKERS}")
    t0 = time.perf_counter()
    domains = list(domains)
    configs = {d: build_network_config(d, cfg) for d in domains}   # rejects non-hostnames
    resolved = resolve_hosts(domains, dns_workers)
    dns_phase = time.perf_counter() - t0

    requests, failures, dns_s = [], [], {}
    for d in domains:
        ip, secs, finished = resolved[d]
        dns_s[d] = round(secs, 3)
        if ip is None:
            rec = empty_record(d, "DNS_FAILED", "NOT_STARTED")
            rec["error"] = "DNS lookup returned no address"
            rec["dns_s"] = dns_s[d]
            rec["elapsed_s"] = round(finished - t0, 2)
            failures.append(rec)
            continue
        requests.append(ServerScanRequest(
            server_location=ServerNetworkLocation(hostname=d, port=443, ip_address=ip),
            network_configuration=configs[d],
            scan_commands=set(scan_commands(include_tls12)),
        ))

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as f:
        for rec in failures:
            f.write(json.dumps(rec) + "\n")
        f.flush()
        if requests:
            observer = TimingObserver(t0)
            scanner = Scanner(**scanner_kwargs(cfg), observers=[observer])
            scanner.queue_scans(requests)
            for result in scanner.get_results():
                rec = record_from_result(result)
                rec["dns_s"] = dns_s.get(rec["domain"])
                rec["probe_done_s"] = observer.probe_done.get(rec["domain"])
                rec["elapsed_s"] = round(time.perf_counter() - t0, 2)
                f.write(json.dumps(rec) + "\n")
                f.flush()             # a crash keeps what was already scanned
    return {"dns_phase_s": round(dns_phase, 2)}