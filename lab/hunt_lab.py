"""Synthetic lab for the beaconing / DNS tunneling hunt.

Generates proxy.csv and dns.csv (7 days, 60 hosts, UTC), then runs the same
logic as the report's queries. Standard library only. All names are invented
and use the reserved .example domain. No network traffic is generated.

Run:  python3 hunt_lab.py
"""
import csv
import math
import random
import statistics as st
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

random.seed(147)
START = datetime(2026, 12, 14, tzinfo=timezone.utc).timestamp()
DAY, HOUR = 86400, 3600
END = START + 7 * DAY
HOSTS = {f"WKS-{n:04d}": f"10.20.4.{i + 10}"
         for i, n in enumerate(list(range(20, 78)) + [147])}
HOSTS["SRV-BUILD-02"] = "10.20.8.12"
B32 = "abcdefghijklmnopqrstuvwxyz234567"
HEX = "0123456789abcdef"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0"


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rnd(chars, n):
    return "".join(random.choice(chars) for _ in range(n))


# ---------------------------------------------------------------- generate
proxy, dns = [], []


def web(t, host, dest, method, out, inn, ua):
    proxy.append((t, host, HOSTS[host], dest, method, out, inn, ua))


def q(t, host, name, qtype="A"):
    dns.append((t, host, HOSTS[host], name, qtype))


def periodic(host, dest, every, jitter, start, end, method, out, inn, ua, hours=None):
    t = start + random.uniform(0, every)
    while t < end:
        if hours is None or hours[0] <= (t % DAY) / HOUR < hours[1]:
            web(t, host, dest, method, random.randint(*out), random.randint(*inn), ua)
        t += every * random.uniform(1 - jitter, 1 + jitter)


sites = [f"site-{i:03d}.example" for i in range(1, 501)]
weights = [1 / i for i in range(1, 501)]
for h in HOSTS:
    # Human browsing: bursts in working hours
    for d in range(7):
        for _ in range(random.randint(8, 20)):
            t = START + d * DAY + random.uniform(3, 13) * HOUR
            for _ in range(random.randint(3, 15)):
                site = random.choices(sites, weights)[0]
                web(t, h, site, "GET", random.randint(300, 1500),
                    random.randint(2000, 400000), CHROME)
                q(t, h, "www." + site)
                if random.random() < 0.4:   # CDN: long hashed names
                    q(t, h, rnd(HEX, 32) + ".img.cdn-assets.example")
                t += random.expovariate(1 / 25)
        # Endpoint protection: file-hash reputation lookups over DNS
        t = START + d * DAY + random.uniform(4, 11) * HOUR
        for _ in range(random.randint(120, 260)):
            q(t, h, rnd(HEX, 40) + ".hash.av-reputation.example")
            t += random.uniform(1, 12)
    # Fleet-wide agent heartbeat
    periodic(h, "edr-heartbeat.example", 600, 0.03, START, END, "POST",
             (700, 900), (150, 250), "EDRAgent/7.2")

# Benign but rare and regular
periodic("SRV-BUILD-02", "status-poll.example", 120, 0.02, START, END, "GET",
         (250, 270), (900, 1100), "UptimeCheck/3.1")
periodic("WKS-0031", "weather-widget.example", 900, 0.02, START, END, "GET",
         (310, 330), (4000, 6000), "WeatherWidget/2.4", hours=(3, 13))

# Simulated malicious activity on one host
BAD = "WKS-0147"
periodic(BAD, "cdn-metrics.example", 300, 0.15, START + 2 * DAY + 2.2 * HOUR, END,
         "POST", (412, 436), (180, 210), "Mozilla/5.0")
for d in (3, 4, 5, 6):
    t, seq = START + d * DAY + 19 * HOUR, 0
    while t < START + d * DAY + 22 * HOUR:
        q(t, BAD, f"{rnd(B32, 52)}.{seq:04x}.sync-node.example",
          "TXT" if random.random() < 0.92 else "A")
        seq += 1
        t += random.uniform(5, 10)

proxy.sort()
dns.sort()
for path, head, rows in (
    ("proxy.csv", "timestamp,src_host,src_ip,dest_host,method,bytes_out,bytes_in,user_agent", proxy),
    ("dns.csv", "timestamp,src_host,src_ip,query,query_type", dns)):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(head.split(","))
        w.writerows([iso(r[0]), *r[1:]] for r in rows)

# ---------------------------------------------------------------- hunt
print(f"proxy events {len(proxy):,} | dns events {len(dns):,} | hosts {len(HOSTS)}")

pairs, prevalence = defaultdict(list), defaultdict(set)
for r in proxy:
    pairs[r[1], r[3]].append(r)
    prevalence[r[3]].add(r[1])
print(f"\nHUNT 1 beaconing: {len(pairs):,} host/destination pairs")

regular, short = [], []
for (h, d), rs in pairs.items():
    gaps = [int(b[0]) - int(a[0]) for a, b in zip(rs, rs[1:])]
    span = (rs[-1][0] - rs[0][0]) / HOUR
    if len(rs) < 200 or span < 24:
        continue
    p25, p50, p75 = st.quantiles(gaps, n=4)
    ratio = (p75 - p25) / p50
    if ratio >= 0.35:
        continue
    regular.append((h, d))
    if len(prevalence[d]) <= 3:
        short.append((h, d))
        cv = st.pstdev(gaps) / st.mean(gaps)
        print(f"  {h} -> {d}: n={len(rs)} median={p50:.0f}s iqr_ratio={ratio:.2f} "
              f"stdev/mean={cv:.2f} span={span:.0f}h out={sum(r[5] for r in rs):,}B "
              f"out/req={min(r[5] for r in rs)}-{max(r[5] for r in rs)} "
              f"first={iso(rs[0][0])} last={iso(rs[-1][0])} {rs[0][4]} {rs[0][7]}")
print(f"  regular pairs {len(regular)} -> after rarity filter {len(short)}")

# ES|QL version: spread of hourly counts instead of event gaps
hourly = defaultdict(Counter)
for r in proxy:
    hourly[r[1], r[3]][int(r[0] // HOUR)] += 1
print("  ES|QL logic (hourly counts):")
for (h, d), c in hourly.items():
    v = list(c.values())
    if len(prevalence[d]) <= 3 and len(v) >= 24:
        print(f"    {h} -> {d}: active_hours={len(v)} avg={st.mean(v):.1f} "
              f"cv={st.pstdev(v) / st.mean(v):.2f} pass={st.pstdev(v) / st.mean(v) < 0.3}")

win = defaultdict(list)
for t, h, ip, name, qt in dns:
    sub, dom = name.rsplit(".", 2)[0], ".".join(name.split(".")[-2:])
    win[int(t // HOUR), h, dom].append((t, sub, name, qt))
print(f"\nHUNT 2 DNS tunneling: {len(win):,} host/domain/hour windows")
hits = defaultdict(list)
for (hr, h, dom), rs in win.items():
    uniq = len({r[1] for r in rs})
    ln = st.mean(len(r[2]) for r in rs)
    txt = sum(r[3] in ("TXT", "NULL") for r in rs) / len(rs)
    if uniq >= 100 and ln >= 50:
        hits[dom].append((hr, h, len(rs), uniq, ln, txt))
for dom, v in hits.items():
    print(f"  {dom}: windows={len(v)} hosts={len({x[1] for x in v})} "
          f"queries/h={min(x[2] for x in v)}-{max(x[2] for x in v)} "
          f"avg_len={st.mean(x[4] for x in v):.0f} txt={st.mean(x[5] for x in v):.0%} "
          f"first={iso(v[0][0] * HOUR)}")
rule = [x for v in hits.values() for x in v if x[5] >= 0.5]
print(f"  rule with TXT/NULL ratio >= 0.5: {len(rule)} windows, "
      f"hosts={sorted({x[1] for x in rule})}")


def entropy(s):
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values())


bad = [r for k, v in win.items() if k[2] == "sync-node.example" for r in v]
cdn = [r for k, v in win.items() if k[2] == "av-reputation.example" for r in v]
lab = [r[1].split(".")[0] for r in bad]
print(f"  tunnel: queries={len(bad)} unique={len({r[1] for r in bad})} "
      f"txt={sum(r[3] == 'TXT' for r in bad) / len(bad):.1%} "
      f"entropy={st.mean(map(entropy, lab)):.2f} vs AV "
      f"{st.mean(entropy(r[1].split('.')[0]) for r in cdn):.2f} "
      f"max payload={sum(len(x) for x in lab) * 5 / 8 / 1024:.0f} KiB "
      f"first={iso(min(r[0] for r in bad))} last={iso(max(r[0] for r in bad))}")
