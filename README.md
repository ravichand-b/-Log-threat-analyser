# Log Threat Analyser

A Python-based cybersecurity tool that analyses server log files and automatically detects threats like brute force attacks, directory scanning, and suspicious login activity.

## Features
- Detects brute force attacks (multiple failed logins)
- Detects directory scanning (multiple 404 errors)
- Detects unusual login times (midnight logins)
- Generates a threat report automatically

## Tools Used
- Python 3
- re (regex)
- collections
- datetime

## How to Run
1. Clone this repository
2. Place your log file in the same folder
3. Run: python analyser.py
4. Check threat_report.txt for results

## Sample Output
[HIGH] Brute Force Attack - IP: 192.168.1.105
[MEDIUM] Directory Scanning - IP: 203.45.67.89
[LOW] Unusual Login Time - IP: 10.0.0.45

## Disclaimer
This tool is for educational purposes only.
