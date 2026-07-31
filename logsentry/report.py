"""
report.py

Turns a Detector result into different output shapes: a colored
terminal summary, a plain .txt report, a .json export, and a .csv
export of flagged IPs. Every format now also shows "near misses" -
IPs that had enough failures to matter but weren't flagged because
they weren't clustered in time - so the tool explains itself instead
of quietly showing zero flags with no context.
"""

import csv
import json

from .colors import c


def print_summary(result: dict, source: str):
    print(c("=" * 58, "dim"))
    print(c(" LOGSENTRY SCAN SUMMARY", "bold", "cyan"))
    print(c("=" * 58, "dim"))
    print(f" Source file        : {source}")
    print(f" Total events       : {result['total_events']}")
    print(f" Successful logins  : {c(str(result['total_success']), 'green')}")
    print(f" Failed attempts    : {c(str(result['total_failed']), 'yellow')}")
    print()

    top_ips = result["ip_counts"].most_common(5)
    if top_ips:
        print(c(" Top sources by failures:", "bold"))
        for ip, n in top_ips:
            print(f"   {ip:<18} {n}")
        print()

    findings = result["findings"]
    print(c(f" Flagged as brute-force ({len(findings)}):", "bold", "red" if findings else "green"))
    if not findings:
        print("   None. Nothing crossed the detection threshold.")
    for f in findings:
        line = f"   [ALERT] {f.ip:<16} {f.count} fails, window {int(f.span_seconds())}s, users: {', '.join(sorted(f.users)) or '-'}"
        print(c(line, "red"))

    near = result.get("near_misses", [])
    if near:
        print()
        print(c(f" Not flagged - failures spread out over time ({len(near)}):", "bold", "yellow"))
        for f in near:
            mins = int(f.span_seconds() / 60)
            line = (f"   {f.ip:<16} {f.count} fails, but spread across ~{mins} min "
                    f"(needs <= {result['window_minutes']} min, or {result['min_failures'] * 3}+ fails, to be flagged)")
            print(c(line, "yellow"))
    print(c("=" * 58, "dim"))


def write_text(result: dict, source: str, path: str):
    lines = [
        "=" * 58,
        " LOGSENTRY SCAN SUMMARY",
        "=" * 58,
        f"Source file        : {source}",
        f"Total events       : {result['total_events']}",
        f"Successful logins  : {result['total_success']}",
        f"Failed attempts    : {result['total_failed']}",
        "",
        "Top sources by failures:",
    ]
    for ip, n in result["ip_counts"].most_common(5):
        lines.append(f"   {ip:<18} {n}")
    lines.append("")
    lines.append(f"Flagged as brute-force ({len(result['findings'])}):")
    if not result["findings"]:
        lines.append("   None. Nothing crossed the detection threshold.")
    for f in result["findings"]:
        lines.append(f"   [ALERT] {f.ip} -> {f.count} fails between {f.first_seen} and {f.last_seen}")

    near = result.get("near_misses", [])
    if near:
        lines.append("")
        lines.append(f"Not flagged - failures spread out over time ({len(near)}):")
        for f in near:
            mins = int(f.span_seconds() / 60)
            lines.append(f"   {f.ip} -> {f.count} fails, but spread across ~{mins} min")
    lines.append("=" * 58)

    with open(path, "w") as fh:
        fh.write("\n".join(lines))


def write_json(result: dict, source: str, path: str):
    payload = {
        "source": source,
        "total_events": result["total_events"],
        "total_success": result["total_success"],
        "total_failed": result["total_failed"],
        "top_sources": result["ip_counts"].most_common(10),
        "findings": [f.to_dict() for f in result["findings"]],
        "near_misses": [f.to_dict() for f in result.get("near_misses", [])],
    }
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=2)


def write_csv(result: dict, path: str):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["flagged", "ip", "failed_attempts", "first_seen", "last_seen", "window_seconds", "usernames_tried"])
        for f in result["findings"]:
            d = f.to_dict()
            w.writerow(["yes", d["ip"], d["failed_attempts"], d["first_seen"], d["last_seen"],
                        d["window_seconds"], ";".join(d["usernames_tried"])])
        for f in result.get("near_misses", []):
            d = f.to_dict()
            w.writerow(["no", d["ip"], d["failed_attempts"], d["first_seen"], d["last_seen"],
                        d["window_seconds"], ";".join(d["usernames_tried"])])
