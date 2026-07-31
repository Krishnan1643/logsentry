"""
cli.py

Entry point registered as the `logsentry` command (see pyproject.toml).
Subcommands:
  logsentry scan <file>        scan a log file and report findings
  logsentry history            show past scan results from local db
  logsentry whitelist ...      manage IPs/sources excluded from detection

There's no format flag - every scan uses the auto-detecting parser,
which reads SSH, local (PAM), and nginx log lines in the same pass.
"""

import argparse
import sys

from . import __version__
from .config import load_config, add_to_whitelist, remove_from_whitelist
from .parsers import AutoParser
from .detector import Detector
from .report import print_summary, write_text, write_json, write_csv
from .storage import save_scan, get_history, get_repeat_offenders
from .colors import c


def cmd_scan(args):
    cfg = load_config()
    parser = AutoParser()
    min_fail = args.min_failures or cfg["min_failures"]
    window = args.window or cfg["window_minutes"]
    whitelist = set(cfg["whitelist"]) | set(args.ignore or [])

    events = []
    with open(args.logfile) as fh:
        for line in fh:
            e = parser.parse_line(line)
            if e:
                events.append(e)

    if not events:
        print(c(f"No recognizable log lines found in {args.logfile}", "yellow"))
        sys.exit(1)

    detector = Detector(min_failures=min_fail, window_minutes=window, whitelist=whitelist)
    result = detector.analyze(events)

    print_summary(result, args.logfile)
    save_scan(args.logfile, result)

    if args.export:
        fmt = args.export.rsplit(".", 1)[-1].lower()
        if fmt == "json":
            write_json(result, args.logfile, args.export)
        elif fmt == "csv":
            write_csv(result, args.export)
        else:
            write_text(result, args.logfile, args.export)
        print(c(f"\nReport written to {args.export}", "cyan"))

    if args.chart:
        _make_chart(result, args.chart)
        print(c(f"Chart written to {args.chart}", "cyan"))

    if result["findings"]:
        sys.exit(2)  # non-zero exit so this can be used in scripts/CI/cron


def _make_chart(result, out_path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    top = result["ip_counts"].most_common(5)
    if not top:
        return
    ips, vals = zip(*top)
    plt.figure(figsize=(8, 5))
    bars = plt.bar(ips, vals, color="#c0392b")
    plt.title("Failed Login Attempts by Source")
    plt.ylabel("Failed Attempts")
    plt.xticks(rotation=20)
    for b, v in zip(bars, vals):
        plt.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.2, str(v), ha="center", fontweight="bold")
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)


def cmd_history(args):
    rows = get_history(limit=args.limit)
    if not rows:
        print("No scans recorded yet. Run `logsentry scan <file>` first.")
        return
    print(c(f"{'ID':<5}{'When':<22}{'Source':<30}{'Events':<8}{'Fails':<7}{'Flagged'}", "bold"))
    for r in rows:
        sid, ran_at, source, total, fails, flagged = r
        color = "red" if flagged else "green"
        print(f"{sid:<5}{ran_at[:19]:<22}{source[:29]:<30}{total:<8}{fails:<7}{c(str(flagged), color)}")

    repeats = get_repeat_offenders()
    if repeats:
        print()
        print(c("Repeat offenders (flagged in 2+ separate scans):", "bold", "red"))
        for ip, scans, total_fails in repeats:
            print(f"   {ip:<18} seen in {scans} scans, {total_fails} total failures")


def cmd_whitelist(args):
    if args.action == "add":
        add_to_whitelist(args.ip)
        print(c(f"Added {args.ip} to whitelist.", "green"))
    elif args.action == "remove":
        remove_from_whitelist(args.ip)
        print(c(f"Removed {args.ip} from whitelist.", "yellow"))
    elif args.action == "list":
        cfg = load_config()
        if not cfg["whitelist"]:
            print("Whitelist is empty.")
        for ip in cfg["whitelist"]:
            print(f"  {ip}")


def build_parser():
    p = argparse.ArgumentParser(prog="logsentry", description="Detect brute-force login attempts in server logs.")
    p.add_argument("--version", action="version", version=f"logsentry {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a log file and report findings")
    s.add_argument("logfile")
    s.add_argument("--min-failures", type=int, dest="min_failures")
    s.add_argument("--window", type=int, help="minutes; failures must cluster within this window")
    s.add_argument("--ignore", action="append", help="IP/source to exclude from this scan (repeatable)")
    s.add_argument("--export", help="write report to this path (.json, .csv, or .txt)")
    s.add_argument("--chart", help="write a bar chart PNG of top offending sources to this path")
    s.set_defaults(func=cmd_scan)

    h = sub.add_parser("history", help="show past scan results")
    h.add_argument("--limit", type=int, default=20)
    h.set_defaults(func=cmd_history)

    wl = sub.add_parser("whitelist", help="manage IPs/sources excluded from detection")
    wl.add_argument("action", choices=["add", "remove", "list"])
    wl.add_argument("ip", nargs="?", default=None)
    wl.set_defaults(func=cmd_whitelist)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "whitelist" and args.action in ("add", "remove") and not args.ip:
        parser.error(f"the '{args.action}' action requires an IP argument")
    args.func(args)


if __name__ == "__main__":
    main()
