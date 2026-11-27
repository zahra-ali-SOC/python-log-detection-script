# Python Log Detection Script

A SOC Level 1 practice project: writing a brute-force and password-spraying detector from scratch in Python, using the same simulated dataset from my Splunk, KQL, and SQL projects.

> **Note:** The dataset is **simulated** (the same 2,094-event Windows login log used across my other projects). This is not real company data.

## Interview Summary

- **What:** Built a Python script to detect brute-force and password-spraying attacks in a login log, without a SIEM.
- **Why:** To understand the same detection logic (`GROUP BY` + `HAVING` in SQL, `stats` + `where` in Splunk, `summarize` + `where` in KQL) at the code level, using plain Python dictionaries and sets.
- **Found:** Same two attackers as every other tool: `203.0.113.45` (217 failed logins, 3 successes — brute force) and `198.51.100.77` (36 failures across 12 different users — password spraying).
- **Skills shown:** reading CSV files, dictionaries for counting, sets for counting unique values, safe dictionary lookups with `.get()`.

## The Script

See [detect.py](detect.py). To run it: 
python3 detect.py
(Expects `windows_login_events.csv` in the same folder — the same dataset from my [Splunk project](https://github.com/zahra-ali-SOC/splunk-brute-force-investigation).)

## How It Works

**1. Read the CSV as dictionaries**, one per row, so columns can be accessed by name (`row['src_ip']`) instead of position.
```python
import csv
with open('windows_login_events.csv') as f:
    reader = csv.DictReader(f)
    for row in reader:
        print(row)
```
![CSV loaded as dictionaries](screenshots/01_csv_loaded_as_dicts.png)

**2. Count failed logins per IP**, the Python equivalent of `GROUP BY src_ip` + `COUNT(*)`, using a dictionary as a "pile counter."
```python
if row['EventCode'] == '4625':
    ip = row['src_ip']
    if ip not in fails:
        fails[ip] = 0
    fails[ip] += 1
```
![Brute force counts per IP](screenshots/02_brute_force_counts.png)

**3. Add the success count and the detection rule** (failures ≥ 20 AND successes ≥ 1), the Python equivalent of SQL's `HAVING`.
![Brute force alert](screenshots/03_brute_force_alert.png)

**4. Use a `set()` to count unique usernames per IP** (the Python equivalent of `COUNT(DISTINCT user)` / `dcount(user)`), for the password-spraying rule.
```python
users = set()
users.add('ali')
users.add('sara')
users.add('ali')  # duplicate, ignored
print(users)       # {'ali', 'sara'}
print(len(users))  # 2
```
![Set demo: duplicates are ignored](screenshots/04_set_demo.png)

**5. Full script output**, both detections running together.
![Both alerts firing correctly](screenshots/05_both_alerts.png)

## Key Concepts Used

| Concept | Purpose | Same idea in SQL/Splunk/KQL |
|---|---|---|
| `csv.DictReader` | Read each row as a named dictionary | `SELECT` columns by name |
| `dict` as a counter (`fails[ip] += 1`) | Count occurrences per key | `GROUP BY ... COUNT(*)` |
| `set()` | Count unique values, auto-drops duplicates | `COUNT(DISTINCT ...)` / `dcount()` |
| `.get(key, default)` | Safely read a key that might not exist (no crash) | — |
| f-strings (`f"ALERT: {ip}..."`) | Insert variables into printed text | `%s` string formatting |

## Why This Matters

Every SIEM detection is ultimately the same shape: **filter rows → group by something → count → compare against a threshold**. Writing it in plain Python, with no SIEM underneath, made that shape much clearer, and it means I can build a quick detection script even without SIEM access, useful for one-off log checks or small environments.

## Limits and Next Steps

- This script reads the whole file into memory at once; for very large logs, I'd process it in chunks instead.
- Thresholds (20 failures, 5 users) are hardcoded; a real version would take these as command-line arguments.
- Next step: have the script output results to a CSV/JSON report instead of just printing, so it could feed into a dashboard.
