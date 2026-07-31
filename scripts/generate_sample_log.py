"""
Generates a fake SSH auth.log for trying out logsentry without needing
a real server. Run from the repo root: python scripts/generate_sample_log.py
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)

safe_ips = ["192.168.1.10", "192.168.1.15", "10.0.0.5"]
bad_ips = ["45.33.12.99", "203.0.113.44", "185.220.101.7"]
usernames = ["root", "admin", "ubuntu", "test", "user", "guest"]

lines = []
start = datetime(2026, 7, 18, 0, 0, 0)

for _ in range(30):
    t = start + timedelta(minutes=random.randint(0, 2000))
    ip = random.choice(safe_ips)
    u = random.choice(usernames[:3])
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} server sshd[1010]: Accepted password for {u} from {ip} port 5{random.randint(1000,9999)} ssh2")

for ip in bad_ips:
    burst_start = start + timedelta(minutes=random.randint(0, 2000))
    for i in range(random.randint(15, 25)):
        t = burst_start + timedelta(seconds=i * random.randint(2, 8))
        u = random.choice(usernames)
        lines.append(f"{t.strftime('%b %d %H:%M:%S')} server sshd[1010]: Failed password for invalid user {u} from {ip} port 5{random.randint(1000,9999)} ssh2")

for _ in range(10):
    t = start + timedelta(minutes=random.randint(0, 2000))
    ip = random.choice(safe_ips)
    u = random.choice(usernames[:3])
    lines.append(f"{t.strftime('%b %d %H:%M:%S')} server sshd[1010]: Failed password for {u} from {ip} port 5{random.randint(1000,9999)} ssh2")

random.shuffle(lines)

out = Path(__file__).resolve().parent.parent / "sample_data" / "auth.log"
out.write_text("\n".join(lines) + "\n")
print(f"Wrote {len(lines)} lines to {out}")
