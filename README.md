🔐 VulnScope – Advanced Web Vulnerability Scanner

VulnScope is a Python-based web vulnerability scanner designed to demonstrate how real-world security tools work internally.
It focuses on logic-driven detection, not blind payload dumping.

This project was built step by step to understand application security concepts, not just tool usage.

🚀 Features
✅ Vulnerability Detection

Reflected XSS Detection

Multi-payload testing

Severity classification (High / Medium / Low)

Basic false-positive reduction

HTML Injection Detection

🔐 Security Misconfiguration Checks

Missing HTTP Security Headers:

Content-Security-Policy (CSP)

X-Frame-Options

X-Content-Type-Options

Referrer-Policy

Strict-Transport-Security (HSTS)

🌐 Smart Networking

Automatic HTTPS → HTTP fallback

Graceful handling of timeouts and unreachable hosts

📄 Reporting

JSON report (machine-readable)

Markdown report (human & GitHub readable)

Supports mixed findings (XSS + headers)

🧠 How VulnScope Works (High Level)

Takes a target URL as input

Parses URL parameters

Injects multiple test payloads

Validates reflection in response

Assigns severity based on payload type

Scans response headers for misconfigurations

Generates structured reports

🛠️ Tech Stack

Language: Python

Libraries:

requests

urllib.parse

json

📦 Project Structure
VulnScope/
│
├── scanner.py               # Main scanner logic
├── requester.py             # HTTP request handler
├── vulnscope_report.json    # Scan report (JSON)
├── vulnscope_report.md      # Scan report (Markdown)
└── README.md

▶️ Usage
1️⃣ Install dependencies
pip install requests

2️⃣ Run the scanner
python scanner.py

3️⃣ Enter target URL

Example:

https://testphp.vulnweb.com/listproducts.php?cat=1

📄 Sample Output
[!!!] Reflected XSS (Script Tag) FOUND
[!] Missing header: Content-Security-Policy
[+] Report saved as vulnscope_report.json
[+] Markdown report saved as vulnscope_report.md

📊 Severity Classification
Severity	Description
High	Direct JavaScript execution (<script>)
Medium	Event-based execution (onerror, onload)
Low	HTML injection without JS execution
⚠️ Disclaimer

This tool is created strictly for educational and authorized testing purposes.

❌ Do NOT use this scanner on real-world websites without explicit permission.
✅ Use only on labs, test environments, or systems you own.

🎯 Learning Outcomes

Understanding how vulnerability scanners work internally

Input reflection & validation logic

Handling false positives

Security headers & browser protections

Writing professional security reports

🧑‍💻 Author

Captain Rogers
Cybersecurity Engineering Student
Aspiring Application Security / VAPT Engineer

⭐ Future Improvements

CLI arguments (--url, --no-xss, --headers-only)

Finding deduplication

Context-aware XSS detection

Additional vulnerability modules

HTML / PDF report export
