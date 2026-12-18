# Login Log Analyzer

A Python tool that reads a Linux SSH `auth.log` and finds brute-force login attempts. It uses only the standard library.

## What it detects

- **Brute force:** any IP with at least *N* failed logins inside a sliding window of *M* minutes (default: 5 in 10 minutes)
- **Usernames tried:** which accounts each attacker went after, like `root` or `admin`
- **Possible break-ins:** a successful login from an IP that was flagged, which may mean the attack worked

## Usage

```bash
python log_analyzer.py /var/log/auth.log
python log_analyzer.py samples/auth.log -y 2026
python log_analyzer.py samples/auth.log -n 5 -w 30 --json
```

Example output on the sample log:

```
Failed logins: 15   Successful logins: 3
Rule: 5+ failures within 10 minutes

[!] 203.0.113.45: 8 failures (peak 8 in window), 2026-12-18T10:02:00 to 2026-12-18T10:02:42
    users tried: root, admin, test, oracle, ubuntu
    WARNING: successful login as admin at 2026-12-18T10:03:10
```

The sample log is made up and uses documentation IP ranges. `198.51.100.7` fails six times but slowly, so it is only caught with a wider window (`-w 30`). This shows why the window size matters.

## How it works

1. Regular expressions pull the time, user and IP out of `Failed password` and `Accepted` lines from `sshd`.
2. Failures are grouped by IP and sorted by time.
3. A sliding window (a `deque`) counts how many failures fall inside any *M*-minute span.
4. Successful logins are checked against the flagged IPs.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Ideas to extend it

- Read Windows Security event exports (event ID 4625)
- Look up the country of each IP
- Write firewall rules to block flagged IPs

## License

MIT
