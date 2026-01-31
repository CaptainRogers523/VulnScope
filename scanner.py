import json
from requester import Requester
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# ---------------- REPORT WRITER ----------------
def write_markdown_report(report):
    lines = []
    lines.append("# VulnScope Scan Report\n")
    lines.append("## Target\n")
    lines.append(f"{report['target']}\n")
    lines.append("## Summary\n")
    lines.append(f"- Total Findings: {report['total_findings']}\n")
    lines.append("## Findings\n")

    for i, finding in enumerate(report["findings"], start=1):
        lines.append(f"### {i}. {finding['type']}\n")
        lines.append(f"- **Severity:** {finding['severity']}\n")

        # XSS type findings
        if "parameter" in finding:
            lines.append(f"- **Parameter:** {finding['parameter']}\n")
            lines.append(f"- **Payload:** `{finding['payload']}`\n")
            lines.append(f"- **URL:** {finding['url']}\n")

        # Security header findings
        elif "header" in finding:
            lines.append(f"- **Missing Header:** {finding['header']}\n")
            lines.append(f"- **URL:** {finding['url']}\n")

        lines.append("")  # spacing

    with open("vulnscope_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ---------------- XSS LOGIC ----------------
XSS_PAYLOADS = [
    {
        "payload": '"><script>alert(1)</script>',
        "severity": "High",
        "type": "Reflected XSS (Script Tag)"
    },
    {
        "payload": '"><img src=x onerror=alert(1)>',
        "severity": "Medium",
        "type": "Reflected XSS (Event Handler)"
    },
    {
        "payload": '<b>VULNSCOPE</b>',
        "severity": "Low",
        "type": "HTML Injection"
    }
]

SECURITY_HEADERS = {
    "Content-Security-Policy": "High",
    "X-Frame-Options": "Medium",
    "X-Content-Type-Options": "Low",
    "Referrer-Policy": "Low",
    "Strict-Transport-Security": "Medium"
}

def scan_security_headers(url, requester):
    print("\n[+] Scanning security headers...\n")

    final_url, response = try_http_fallback(url, requester)

    if not response:
        print("[-] Could not fetch headers")
        return []

    missing = []
    headers = response.headers

    for header, severity in SECURITY_HEADERS.items():
        if header not in headers:
            print(f"[!] Missing header: {header}")
            missing.append({
                "type": "Missing Security Header",
                "header": header,
                "severity": severity,
                "url": final_url
            })
        else:
            print(f"[+] {header} present")

    return missing


def is_real_xss(response_text, payload):
    if payload in response_text:
        if "&lt;script&gt;" in response_text or "&quot;" in response_text:
            return False
        return True
    return False


def try_http_fallback(url, requester):
    response = requester.send_request(url)

    if response:
        return url, response

    if url.startswith("https://"):
        fallback_url = url.replace("https://", "http://", 1)
        print("[!] HTTPS failed, trying HTTP fallback...")
        response = requester.send_request(fallback_url)

        if response:
            return fallback_url, response

    return None, None


# ---------------- UI ----------------
def banner():
    print("=" * 40)
    print("        VulnScope Scanner")
    print("        Version 1.0")
    print("=" * 40)

#---------------- MAIN ----------------
def main():
    banner()

    url = input("[?] Enter target URL: ").strip()

    if not url.startswith("http"):
        print("[!] URL must start with http:// or https://")
        return

    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    requester = Requester()
    findings = []

    # ---------------- XSS SCANNING ----------------
    if params:
        print("\n[+] Testing parameters...\n")

        for param in params:
            for entry in XSS_PAYLOADS:
                payload = entry["payload"]
                severity = entry["severity"]
                vuln_type = entry["type"]

                test_params = params.copy()
                test_params[param] = payload

                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))

                print(f"[>] Testing {param} with payload ({severity})")

                final_url, response = try_http_fallback(test_url, requester)

                if response and is_real_xss(response.text, payload):
                    print(f"[!!!] {vuln_type} FOUND")
                    print(f"      Parameter : {param}")
                    print(f"      Severity  : {severity}")
                    print(f"      URL       : {final_url}\n")

                    findings.append({
                        "type": vuln_type,
                        "parameter": param,
                        "payload": payload,
                        "url": final_url,
                        "severity": severity
                    })
    else:
        print("[-] No parameters found for XSS testing")

    # ---------------- SECURITY HEADERS SCAN ----------------
    header_findings = scan_security_headers(url, requester)
    findings.extend(header_findings)

    # -------- REPORT GENERATION --------
    if findings:
        report = {
            "target": url,
            "total_findings": len(findings),
            "findings": findings
        }

        with open("vulnscope_report.json", "w") as f:
            json.dump(report, f, indent=4)

        write_markdown_report(report)

        print("\n[+] Report saved as vulnscope_report.json")
        print("[+] Markdown report saved as vulnscope_report.md")
    else:
        print("\n[+] No vulnerabilities found")


if __name__ == "__main__":
    main()
