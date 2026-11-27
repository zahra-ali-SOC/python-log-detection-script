"""
Python Log Detection Script
Reads a simulated Windows login event log (CSV) and flags:
  1. Brute force: one IP with many failed logins AND at least one success
  2. Password spraying: one IP trying many different usernames

This is the Python version of detections already built in Splunk, KQL, and SQL
in earlier projects, same logic, different tool.
"""

import csv

CSV_PATH = 'windows_login_events.csv'

fails = {}
successes = {}
ip_users = {}

with open(CSV_PATH) as f:
    reader = csv.DictReader(f)
    for row in reader:
        ip = row['src_ip']
        user = row['user']

        if row['EventCode'] == '4625':
            if ip not in fails:
                fails[ip] = 0
            fails[ip] += 1

            if ip not in ip_users:
                ip_users[ip] = set()
            ip_users[ip].add(user)

        if row['EventCode'] == '4624':
            if ip not in successes:
                successes[ip] = 0
            successes[ip] += 1

print("Checking for brute force...")
for ip in fails:
    fail_count = fails[ip]
    success_count = successes.get(ip, 0)
    if fail_count >= 20 and success_count >= 1:
        print(f"ALERT: {ip} had {fail_count} failures and {success_count} successes")

print("\nChecking for password spraying...")
for ip in ip_users:
    unique_users = len(ip_users[ip])
    fail_count = fails.get(ip, 0)
    if unique_users >= 5 and fail_count >= 10:
        print(f"ALERT: {ip} tried {unique_users} different users, {fail_count} failures total")
