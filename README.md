# Threat Hunt: Outbound Beaconing and DNS Tunneling

A proactive, hypothesis-driven hunt through proxy and DNS logs, with no prior alert. It goes from hypothesis to findings to a scheduled detection rule.

> All logs, hosts, IPs and domains are synthetic. No real organization's data is used.

**Result:** 1 of 60 hosts showed both web beaconing and DNS tunneling behavior. Read the [full report](REPORT.md).

| Stage of the beaconing hunt | Host and destination pairs |
| --- | --- |
| All pairs | 14,690 |
| Contacted at regular intervals | 63 |
| Destination used by 3 or fewer hosts | 3 |
| Suspicious after triage | 1 |

**MITRE ATT&CK:** T1071.001 (Web Protocols), T1071.004 (DNS)

## Repository contents

| Path | Contents |
| --- | --- |
| [REPORT.md](REPORT.md) | Full hunt report |
| [queries/](queries) | Splunk SPL, Elastic ES\|QL and Kibana KQL |
| [detections/](detections) | Scheduled Splunk rule and example allowlist |
| [lab/hunt_lab.py](lab/hunt_lab.py) | Generates the logs and runs the hunt logic |
| [screenshots/](screenshots) | SIEM results |

## Reproduce the results

Requires Python 3.8 or later and no extra packages.

```bash
cd lab
python3 hunt_lab.py
```

This prints the findings and writes `proxy.csv` and `dns.csv`. To test the SPL, load them into Splunk indexes named `proxy` and `dns`, set the time range to 14 to 20 December 2026 (UTC), and remove `earliest` and `latest` from the queries.

## Validation status

- [x] Detection logic tested in Python on the synthetic dataset
- [ ] SPL queries run in Splunk
- [ ] ES|QL queries run in Elastic

## Limitations

- Synthetic traffic is cleaner than real traffic, so thresholds need tuning before production use.
- The scheduled DNS rule relies on TXT or NULL queries. Tunnels using A or AAAA records need the broader hunt query.
