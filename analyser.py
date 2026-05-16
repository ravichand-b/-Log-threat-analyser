import re
from collections import defaultdict
from datetime import datetime

# ---- Read the log file ----
def read_log(filename):
    with open(filename, 'r') as f:
        return f.readlines()

# ---- Extract data from each line ----
def parse_line(line):
    pattern = r'(\d+\.\d+\.\d+\.\d+).*\[(.+?)\].*"(\w+)\s+(\S+).*"\s+(\d+)'
    match = re.search(pattern, line)
    if match:
        return {
            'ip': match.group(1),
            'time': match.group(2),
            'method': match.group(3),
            'path': match.group(4),
            'status': match.group(5)
        }
    return None

# ---- Detection Rules ----
def detect_threats(logs):
    failed_logins = defaultdict(int)
    dir_scan = defaultdict(set)
    threats = []

    for log in logs:
        data = parse_line(log)
        if not data:
            continue

        ip = data['ip']
        status = data['status']
        path = data['path']

        # Rule 1 — Brute Force (5+ failed logins)
        if status == '401':
            failed_logins[ip] += 1
            if failed_logins[ip] == 5:
                threats.append({
                    'level': 'HIGH',
                    'type': 'Brute Force Attack',
                    'ip': ip,
                    'detail': f"{failed_logins[ip]}+ failed login attempts detected"
                })

        # Rule 2 — Directory Scanning (4+ different 404s)
        if status == '404':
            dir_scan[ip].add(path)
            if len(dir_scan[ip]) == 4:
                threats.append({
                    'level': 'MEDIUM',
                    'type': 'Directory Scanning',
                    'ip': ip,
                    'detail': f"Scanning {len(dir_scan[ip])} different paths"
                })

        # Rule 3 — Late night login (between midnight and 5am)
        if status == '200' and 'login' in path:
            time_str = data['time'].split(':')
            hour = int(time_str[1])
            if 0 <= hour < 5:
                threats.append({
                    'level': 'LOW',
                    'type': 'Unusual Login Time',
                    'ip': ip,
                    'detail': f"Successful login at odd hour — {hour}:00 AM"
                })

    return threats

# ---- Generate Report ----
def generate_report(threats, total_lines):
    print("\n" + "="*45)
    print("       THREAT DETECTION REPORT")
    print("="*45)
    print(f"Generated : {datetime.now().strftime('%d-%b-%Y %H:%M:%S')}")
    print(f"Log lines analysed : {total_lines}")
    print(f"Total threats found : {len(threats)}")
    print("="*45)

    if not threats:
        print("\nNo threats detected. Log looks clean!")
    else:
        for t in threats:
            print(f"\n[{t['level']}] {t['type']}")
            print(f"  IP Address : {t['ip']}")
            print(f"  Detail     : {t['detail']}")

    print("\n" + "="*45)

    # Save report to file
    with open("threat_report.txt", "w") as f:
        f.write("THREAT DETECTION REPORT\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write(f"Threats found: {len(threats)}\n\n")
        for t in threats:
            f.write(f"[{t['level']}] {t['type']} — IP: {t['ip']}\n")
            f.write(f"Detail: {t['detail']}\n\n")

    print("Report saved to threat_report.txt")

# ---- Run Everything ----
logs = read_log("sample_log.log")
threats = detect_threats(logs)
generate_report(threats, len(logs))