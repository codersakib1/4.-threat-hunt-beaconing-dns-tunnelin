# Threat Hunting Report: Outbound Beaconing and DNS Tunneling

Dec 27, 2026 · Md. Sheybul Alif Sakib

One of 60 hosts, WKS-0147, showed both regular web beaconing and DNS tunneling behavior. No alert had fired. This is a portfolio exercise: all logs, hosts, IPs and domains are synthetic.

## 1. Hunt metadata

| Field | Value |
| --- | --- |
| Hunt ID | TH-2026-012 |
| Analyst | Md. Sheybul Alif Sakib |
| Report date | 2026-12-27 |
| Log period | 2026-12-14 to 2026-12-20 (UTC) |
| Trigger | Proactive, hypothesis-driven; no prior alert |
| Status | Completed: hypothesis supported, recommended for incident response |
| Scope | 60 hosts, 119,526 proxy events, 157,891 DNS events |
| MITRE ATT&CK | T1071.001 Web Protocols, T1071.004 DNS |

## 2. Hypothesis

**If a host is compromised, it will contact a destination that few other hosts use, either at near-constant intervals over the proxy or through many long, unique DNS subdomains under one domain.**

- **Supported if:** at least one host and destination pair passes the thresholds in section 4 and triage finds no business explanation.
- **Not supported if:** every pair that passes is traced to known software, or none passes.
- **Why no alert fired:** each request looks normal alone. The pattern only appears when events are grouped by host, destination and time.

## 3. Data sources and required log fields

| Source | Purpose | Splunk field | Elastic (ECS) field |
| --- | --- | --- | --- |
| Both | Interval and time window | `_time` | `@timestamp` |
| Both | Identify the client | `src_ip` | `source.ip` |
| Proxy | Destination and rarity | `dest_host` | `destination.domain` |
| Proxy | Request size consistency | `bytes_out`, `bytes_in` | `source.bytes`, `destination.bytes` |
| Proxy | Triage context | `method`, `user_agent` | `http.request.method`, `user_agent.original` |
| DNS | Name length and uniqueness | `query` | `dns.question.name`, `dns.question.subdomain` |
| DNS | Group by parent domain | extracted from `query` | `dns.question.registered_domain` |
| DNS | Unusual record types | `query_type` | `dns.question.type` |

- **Client IP:** DNS logs must record the original client, not only the internal resolver.
- **HTTPS:** without TLS inspection, the proxy usually logs only the CONNECT request, so method and per-request size may be missing.
- **Blind spot:** DNS over HTTPS bypasses DNS logs and must be hunted in proxy or firewall data.

## 4. Hunt queries

Each query groups events to expose a pattern, then keeps only rare or extreme results. Index names, field names and thresholds need tuning for each environment.

### 4.1 Beaconing, Splunk SPL

This finds destinations used by three or fewer hosts and contacted at steady intervals. The quartile spread is used because one overnight gap badly distorts a standard deviation.

```spl
index=proxy earliest=-7d@d latest=@d
| eventstats dc(src_ip) as host_count by dest_host
| where host_count<=3
| sort 0 src_ip dest_host _time
| streamstats current=f last(_time) as prev_time by src_ip dest_host
| eval gap=_time-prev_time
| stats count median(gap) as median_gap perc25(gap) as p25 perc75(gap) as p75
    sum(bytes_out) as total_out min(_time) as first_seen max(_time) as last_seen
    by src_ip dest_host host_count
| eval spread=round((p75-p25)/median_gap,2), span_h=round((last_seen-first_seen)/3600,1)
| where count>=200 AND span_h>=24 AND spread<0.35
| convert ctime(first_seen) ctime(last_seen)
| sort spread
```

### 4.2 Beaconing, Elastic ES|QL

This version measures how steady the hourly request count is, instead of the gap between events.

```esql
FROM logs-proxy-*
| WHERE @timestamp >= NOW() - 7 days
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS hits = COUNT(*) BY source.ip, destination.domain, hour
| STATS active_hours = COUNT(*), avg_hits = AVG(hits), sd_hits = STD_DEV(hits)
    BY source.ip, destination.domain
| STATS host_count = COUNT(*), src = VALUES(source.ip),
    active_hours = MAX(active_hours), avg_hits = MAX(avg_hits),
    cv = MIN(sd_hits / avg_hits) BY destination.domain
| WHERE host_count <= 3 AND active_hours >= 24 AND cv < 0.3
| SORT cv ASC
```

### 4.3 DNS tunneling, Splunk SPL

This finds hosts that send at least 100 unique, long names to one domain within an hour.

```spl
index=dns earliest=-7d@d latest=@d
| rex field=query "^(?<sub>.+)\.(?<domain>[^.]+\.[^.]+)$"
| eval qlen=len(query), is_txt=if(in(query_type,"TXT","NULL"),1,0)
| bin _time span=1h
| stats count as queries dc(sub) as uniq_subs avg(qlen) as avg_len avg(is_txt) as txt_ratio
    by _time src_ip domain
| where uniq_subs>=100 AND avg_len>=50
| sort - txt_ratio uniq_subs
```

The pattern treats the last two labels as the domain. For suffixes such as `.co.uk`, use a public suffix parser such as Splunk's URL Toolbox.

### 4.4 DNS tunneling, Elastic ES|QL

```esql
FROM logs-dns-*
| WHERE @timestamp >= NOW() - 7 days
| EVAL hour = DATE_TRUNC(1 hour, @timestamp),
    qlen = LENGTH(dns.question.name),
    is_txt = CASE(dns.question.type IN ("TXT", "NULL"), 1, 0)
| STATS queries = COUNT(*), uniq_subs = COUNT_DISTINCT(dns.question.subdomain),
    avg_len = AVG(qlen), txt_ratio = AVG(is_txt)
    BY hour, source.ip, dns.question.registered_domain
| WHERE uniq_subs >= 100 AND avg_len >= 50
| SORT txt_ratio DESC, uniq_subs DESC
```

### 4.5 Pivot on the suspect host, Kibana KQL

Kibana KQL filters events but cannot aggregate them, so it is used here for triage.

```kql
source.ip : "10.20.4.68" and (destination.domain : "cdn-metrics.example" or dns.question.registered_domain : "sync-node.example")
```

## 5. Findings

**Verdict: suspicious, high confidence.** WKS-0147 (10.20.4.68) passed both hunts with two unrelated rare domains. Endpoint evidence is still needed to confirm malware and identify the process.

### 5.1 Anomaly: WKS-0147

| Evidence | Web beaconing | DNS tunneling |
| --- | --- | --- |
| Destination (defanged) | `cdn-metrics[.]example` | `sync-node[.]example` |
| First seen (UTC) | 2026-12-16 02:14 | 2026-12-17 19:00 |
| Last seen (UTC) | 2026-12-20 23:57 | 2026-12-20 21:59 |
| Volume | 1,414 POST requests | 5,772 queries, every name unique |
| Pattern | Median gap 299 s, quartile spread 0.14 | 476 to 485 queries per hour, 19:00 to 22:00 daily |
| Content | 412 to 436 bytes out per request | Average name length 75, 92% TXT |
| Other hosts contacting it | None | None |

- **Why it is not normal browsing:** the beacon ran day and night for 118 hours, with near-identical request sizes and a bare `Mozilla/5.0` user agent.
- **Possible data loss:** the DNS names could carry at most about 183 KiB, assuming Base32 encoding. What was sent is unknown.

### 5.2 Benign noise filtered out

| Destination | Why it looked suspicious | Why it was cleared |
| --- | --- | --- |
| `edr-heartbeat.example` | Regular 10-minute POST requests | Used by all 60 hosts; removed by the rarity filter |
| `status-poll.example` | One host, every 120 s | Build server using a named uptime monitor, GET only |
| `weather-widget.example` | One host, every 15 min | Named desktop widget, active only in working hours, GET only |
| `av-reputation.example` | 413 hourly windows of long, unique names | Used by all 60 hosts, no TXT records, fixed-length file hashes |

The beaconing hunt went from 14,690 host and destination pairs to 63 regular pairs, then 3 rare ones, then 1 after triage.

## 6. Remediation and next steps

### 6.1 Response actions

| Priority | Action | Owner |
| --- | --- | --- |
| Immediate | Isolate WKS-0147 through EDR; capture memory before any reboot | Incident response |
| Immediate | Block both domains at the proxy and sinkhole them in DNS | Network security |
| 24 hours | Identify the process, persistence and initial access around 2026-12-16 02:14 UTC | Incident response |
| 24 hours | Search 90 days of logs for both domains across all hosts | Threat hunting |
| 24 hours | Reset credentials used on the host and revoke active sessions | Identity team |
| 72 hours | Reimage the host once evidence is preserved | IT operations |
| 30 days | Allow outbound DNS only from internal resolvers; restrict DNS over HTTPS | Network security |

### 6.2 Scheduled detection rules

| Setting | DNS tunneling | Beaconing |
| --- | --- | --- |
| Schedule | Hourly at minute 10, previous full hour | Daily at 06:00 UTC, previous 7 days |
| Logic | Query 4.3 plus `txt_ratio>=0.5` | Query 4.1 plus allowlist |
| Severity | High | Medium |
| Suppression | Same host and domain, 24 hours | Same host and destination, 7 days |
| Result on this dataset | 12 of 12 tunnel hours flagged, 0 false positives | 1 true positive, 2 false positives before allowlisting |

Splunk configuration for the DNS rule:

```ini
[TH-2026-012 - Possible DNS Tunneling]
search = index=dns \
| rex field=query "^(?<sub>.+)\.(?<domain>[^.]+\.[^.]+)$" \
| search NOT [| inputlookup dns_tunnel_allowlist.csv | fields domain] \
| eval qlen=len(query), is_txt=if(in(query_type,"TXT","NULL"),1,0) \
| stats count as queries dc(sub) as uniq_subs avg(qlen) as avg_len avg(is_txt) as txt_ratio by src_ip domain \
| where uniq_subs>=100 AND avg_len>=50 AND txt_ratio>=0.5
dispatch.earliest_time = -1h@h
dispatch.latest_time = @h
cron_schedule = 10 * * * *
enableSched = 1
counttype = number of events
relation = greater than
quantity = 0
alert.track = 1
alert.severity = 4
alert.digest_mode = 0
alert.suppress = 1
alert.suppress.fields = src_ip,domain
alert.suppress.period = 24h
```

In Elastic, use query 4.4 as an ES|QL detection rule with the same extra condition, schedule and suppression.

### 6.3 Known gaps and follow-up

- **Tunnels using A or AAAA records** pass the 0.5 TXT condition unnoticed. Rerun query 4.3 without it each month.
- **Slow or highly randomized beacons** can fail the count or spread conditions and be missed.
- **Allowlist entries** need an owner, a reason and a review date, so an attacker cannot hide behind an old exception.
- **Before production,** run both rules in report-only mode for two weeks and tune against real traffic.
