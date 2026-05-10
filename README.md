# Web Security Audit Helper

A Python automation tool that performs basic security posture checks on websites you own or are authorized to review.

## What this project does
This tool checks website status, response time, HTTPS usage, security headers, mixed content, and insecure form actions, then generates a clear audit report.

## Features
- Checks HTTP status code
- Measures response time
- Detects redirects
- Checks HTTPS usage
- Reviews common security headers
- Detects insecure form submissions
- Detects mixed content
- Generates a security score
- Saves text and JSON reports

## Tech Stack
- Python 3
- requests
- beautifulsoup4
- argparse
- json
- pathlib

## Folder Structure
```text
web-security-audit-helper/
├── auditor.py
├── requirements.txt
├── README.md
├── .gitignore
├── reports/
└── screenshots/
```

## Usage

### Basic audit
```bash
python auditor.py example.com
```

### Save text and JSON reports
```bash
python auditor.py example.com --save reports/audit_report.txt --json reports/audit_report.json
```

## Example Output
```text
Security Score     : 70/100
HTTPS Enabled      : Yes
```

## Why this is useful
Clients and teams often want a quick, readable summary of basic website security posture. This tool helps identify missing headers, insecure forms, and mixed content in an easy-to-understand format.

## Screenshots

### Terminal Output
![Demo](screenshots/demo.png)

## Future Improvements
- Add multiple URL support
- Add CSV export
- Add colored terminal output
- Add scheduled checks
- Add email alerts

## License
MIT