import argparse
import json
import time
from pathlib import Path
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup


SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps reduce XSS and injection risks",
    "Strict-Transport-Security": "Forces HTTPS for future requests",
    "X-Frame-Options": "Helps prevent clickjacking",
    "X-Content-Type-Options": "Prevents MIME sniffing",
    "Referrer-Policy": "Controls referrer information",
    "Permissions-Policy": "Restricts browser features",
}


def normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


def check_security_headers(response):
    header_results = {}
    missing_headers = []

    for header_name, description in SECURITY_HEADERS.items():
        present = header_name in response.headers
        header_results[header_name] = {
            "present": present,
            "value": response.headers.get(header_name, ""),
            "description": description,
        }
        if not present:
            missing_headers.append(header_name)

    return header_results, missing_headers


def detect_mixed_content(soup):
    insecure_items = []

    tags_to_check = [
        ("script", "src"),
        ("img", "src"),
        ("iframe", "src"),
        ("link", "href"),
        ("source", "src"),
        ("video", "src"),
        ("audio", "src"),
    ]

    for tag_name, attr_name in tags_to_check:
        for tag in soup.find_all(tag_name):
            value = tag.get(attr_name)
            if value and value.startswith("http://"):
                insecure_items.append(
                    {
                        "type": tag_name,
                        "attribute": attr_name,
                        "value": value,
                        "issue": "Mixed content resource loaded over HTTP",
                    }
                )

    return insecure_items


def detect_insecure_forms(soup):
    insecure_forms = []

    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        method = (form.get("method") or "GET").upper()

        if action.startswith("http://"):
            insecure_forms.append(
                {
                    "method": method,
                    "action": action,
                    "issue": "Form submits data over HTTP",
                }
            )

    return insecure_forms


def audit_website(url: str, timeout: int = 10):
    normalized_url = normalize_url(url)
    parsed = urlparse(normalized_url)

    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")

    headers = {
        "User-Agent": "WebSecurityAuditHelper/1.0"
    }

    start_time = time.perf_counter()
    response = requests.get(
        normalized_url,
        headers=headers,
        timeout=timeout,
        allow_redirects=True
    )
    elapsed = time.perf_counter() - start_time

    soup = BeautifulSoup(response.text, "html.parser")

    header_results, missing_headers = check_security_headers(response)
    insecure_forms = detect_insecure_forms(soup)
    mixed_content = detect_mixed_content(soup)

    final_parsed = urlparse(response.url)
    is_https = final_parsed.scheme.lower() == "https"

    score = 100
    score -= min(40, len(missing_headers) * 10)
    if not is_https:
        score -= 20
    score -= min(30, len(insecure_forms) * 15)
    score -= min(20, len(mixed_content) * 5)
    score = max(0, score)

    recommendations = []

    if missing_headers:
        recommendations.append("Add the missing security headers on the server.")
    if not is_https:
        recommendations.append("Enable HTTPS and redirect all traffic to HTTPS.")
    if insecure_forms:
        recommendations.append("Change all form actions to HTTPS endpoints.")
    if mixed_content:
        recommendations.append("Remove HTTP resources and serve all assets over HTTPS.")
    if not recommendations:
        recommendations.append("Basic checks look good. Continue periodic security reviews.")

    result = {
        "input_url": normalized_url,
        "final_url": response.url,
        "status_code": response.status_code,
        "reason": response.reason,
        "response_time_seconds": elapsed,
        "is_https": is_https,
        "security_score": score,
        "server": response.headers.get("Server", "Unknown"),
        "content_type": response.headers.get("Content-Type", "Unknown"),
        "redirect_count": len(response.history),
        "security_headers": header_results,
        "missing_headers": missing_headers,
        "insecure_forms": insecure_forms,
        "mixed_content": mixed_content,
        "recommendations": recommendations,
    }

    response.close()
    return result


def print_report(result: dict):
    print("\n" + "=" * 75)
    print("WEB SECURITY AUDIT REPORT")
    print("=" * 75)
    print(f"Target URL         : {result['input_url']}")
    print(f"Final URL          : {result['final_url']}")
    print(f"Status Code        : {result['status_code']} {result['reason']}")
    print(f"Response Time      : {result['response_time_seconds']:.2f}s")
    print(f"Redirects          : {result['redirect_count']}")
    print(f"HTTPS Enabled      : {'Yes' if result['is_https'] else 'No'}")
    print(f"Security Score     : {result['security_score']}/100")
    print(f"Server             : {result['server']}")
    print(f"Content Type       : {result['content_type']}")
    print("-" * 75)

    print("\nSecurity Headers:")
    for header, info in result["security_headers"].items():
        status = "Present" if info["present"] else "Missing"
        print(f"- {header}: {status}")

    print("\nInsecure Forms:")
    if result["insecure_forms"]:
        for form in result["insecure_forms"]:
            print(f"- Method: {form['method']}, Action: {form['action']}")
    else:
        print("- None")

    print("\nMixed Content:")
    if result["mixed_content"]:
        for item in result["mixed_content"]:
            print(f"- <{item['type']}> {item['value']}")
    else:
        print("- None")

    print("\nRecommendations:")
    for rec in result["recommendations"]:
        print(f"- {rec}")

    print("=" * 75)


def build_text_report(result: dict) -> str:
    lines = []
    lines.append("WEB SECURITY AUDIT REPORT")
    lines.append("=" * 40)
    lines.append(f"Target URL         : {result['input_url']}")
    lines.append(f"Final URL          : {result['final_url']}")
    lines.append(f"Status Code        : {result['status_code']} {result['reason']}")
    lines.append(f"Response Time      : {result['response_time_seconds']:.2f}s")
    lines.append(f"Redirects          : {result['redirect_count']}")
    lines.append(f"HTTPS Enabled      : {'Yes' if result['is_https'] else 'No'}")
    lines.append(f"Security Score     : {result['security_score']}/100")
    lines.append(f"Server             : {result['server']}")
    lines.append(f"Content Type       : {result['content_type']}")
    lines.append("")

    lines.append("Security Headers:")
    for header, info in result["security_headers"].items():
        status = "Present" if info["present"] else "Missing"
        lines.append(f"- {header}: {status}")

    lines.append("")
    lines.append("Insecure Forms:")
    if result["insecure_forms"]:
        for form in result["insecure_forms"]:
            lines.append(f"- Method: {form['method']}, Action: {form['action']}")
    else:
        lines.append("- None")

    lines.append("")
    lines.append("Mixed Content:")
    if result["mixed_content"]:
        for item in result["mixed_content"]:
            lines.append(f"- <{item['type']}> {item['value']}")
    else:
        lines.append("- None")

    lines.append("")
    lines.append("Recommendations:")
    for rec in result["recommendations"]:
        lines.append(f"- {rec}")

    return "\n".join(lines)


def save_text_report(text_report: str, output_file: str):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(text_report, encoding="utf-8")


def save_json_report(result: dict, output_file: str):
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Audit a website for basic security posture checks."
    )
    parser.add_argument("url", help="Website URL to audit")
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds"
    )
    parser.add_argument(
        "--save",
        default=None,
        help="Save a text report to a file"
    )
    parser.add_argument(
        "--json",
        dest="json_file",
        default=None,
        help="Save a JSON report to a file"
    )

    args = parser.parse_args()

    try:
        result = audit_website(args.url, timeout=args.timeout)
        print_report(result)

        text_report = build_text_report(result)

        if args.save:
            save_text_report(text_report, args.save)
            print(f"\nText report saved to: {args.save}")

        if args.json_file:
            save_json_report(result, args.json_file)
            print(f"JSON report saved to: {args.json_file}")

    except requests.exceptions.RequestException as exc:
        print(f"[ERROR] Request failed: {exc}")
    except ValueError as exc:
        print(f"[ERROR] {exc}")
    except Exception as exc:
        print(f"[ERROR] Unexpected failure: {exc}")


if __name__ == "__main__":
    main()