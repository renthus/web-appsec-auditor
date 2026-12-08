import argparse
import json
import re
import urllib.request
from datetime import datetime
from typing import Dict, List


SECURITY_HEADERS = {
    "Content-Security-Policy": ("Protects against XSS and data injection attacks", 25),
    "Strict-Transport-Security": ("Enforces HTTPS and prevents protocol downgrade", 20),
    "X-Frame-Options": ("Prevents clickjacking attacks", 15),
    "X-Content-Type-Options": ("Prevents MIME-type sniffing", 15),
    "Referrer-Policy": ("Controls referrer information leakage", 15),
    "Permissions-Policy": ("Restricts browser APIs (camera, mic, geolocation)", 10),
}

ATTACK_SIGNATURES = [
    ("SQLi", re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+1\s*=\s*1|'--|\bdrop\s+table\b|\bsleep\s*\()", re.IGNORECASE)),
    ("XSS", re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=|<img[^>]+onerror)", re.IGNORECASE)),
    ("Path Traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd)", re.IGNORECASE)),
]


def compute_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_http_headers(url: str, demo: bool = False) -> Dict:
    if demo:
        raw_headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
        status_code = 200
    else:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "WebAppSecAuditor/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw_headers = dict(resp.headers.items())
            status_code = resp.status

    normalized = {k.lower(): v for k, v in raw_headers.items()}
    score = 0
    findings = []

    for header, (purpose, weight) in SECURITY_HEADERS.items():
        value = normalized.get(header.lower())
        present = value is not None
        if present:
            score += weight
        findings.append({
            "header": header,
            "present": present,
            "value": value or "",
            "weight": weight,
            "purpose": purpose,
        })

    return {
        "mode": "headers",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "target": url,
        "http_status": status_code,
        "score": score,
        "grade": compute_grade(score),
        "findings": findings,
    }


def scan_logs_for_payloads(lines: List[str], source_name: str) -> Dict:
    detections = []
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        for attack_type, pattern in ATTACK_SIGNATURES:
            if pattern.search(line):
                detections.append({
                    "line": line_no,
                    "type": attack_type,
                    "severity": "HIGH",
                    "sample": line[:140],
                })
    return {
        "mode": "log-scan",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "source": source_name,
        "lines_scanned": len(lines),
        "detections": detections,
    }


def demo_log_lines() -> List[str]:
    return [
        '192.168.1.10 - "GET /index.html HTTP/1.1" 200',
        '192.168.1.44 - "GET /login?user=admin\' OR 1=1-- HTTP/1.1" 403',
        '192.168.1.52 - "GET /search?q=<script>alert(1)</script> HTTP/1.1" 400',
        '192.168.1.60 - "GET /download?file=../../etc/passwd HTTP/1.1" 403',
        '192.168.1.15 - "GET /about HTTP/1.1" 200',
    ]


def print_headers_report(report: Dict) -> None:
    print("=" * 68)
    print(f"WEB APPSEC HEADERS AUDIT | {report['target']}")
    print("=" * 68)
    print(f"HTTP Status : {report['http_status']} | Score: {report['score']}/100 (Grade {report['grade']})\n")
    for f in report["findings"]:
        mark = "[OK]  " if f["present"] else "[MISS]"
        print(f"  {mark} {f['header']:<28} ({f['weight']} pts) — {f['purpose']}")


def print_log_report(report: Dict) -> None:
    print("=" * 68)
    print(f"WEB APPSEC LOG SCANNER | {report['source']}")
    print("=" * 68)
    print(f"Lines scanned: {report['lines_scanned']} | Suspicious payloads: {len(report['detections'])}\n")
    for d in report["detections"]:
        print(f"  [{d['severity']}] Line {d['line']} ({d['type']}): {d['sample']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-appsec-auditor",
        description="Defensive AppSec CLI: passive HTTP security headers audit + SQLi/XSS/Traversal log detector.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_hdr = sub.add_parser("headers", help="Passively audit HTTP security headers (CSP, HSTS, X-Frame-Options, etc.)")
    p_hdr.add_argument("--url", default="https://example.com", help="Target URL to inspect passively")
    p_hdr.add_argument("--demo", action="store_true", help="Run offline with sample headers")
    p_hdr.add_argument("--json", dest="json_out", help="Export audit report to JSON")

    p_log = sub.add_parser("log-scan", help="Scan web server logs for SQLi, XSS, and Path Traversal patterns")
    p_log.add_argument("--file", help="Path to access log file")
    p_log.add_argument("--demo", action="store_true", help="Run offline with sample attack log entries")
    p_log.add_argument("--json", dest="json_out", help="Export scan report to JSON")

    return parser


def main():
    args = build_parser().parse_args()
    if args.command == "headers":
        report = audit_http_headers(args.url, demo=args.demo)
        print_headers_report(report)
    else:
        if args.demo or not args.file:
            report = scan_logs_for_payloads(demo_log_lines(), "demo_access.log")
        else:
            with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
                report = scan_logs_for_payloads(f.readlines(), args.file)
        print_log_report(report)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\n[+] JSON report saved to: {args.json_out}")


if __name__ == "__main__":
    main()
