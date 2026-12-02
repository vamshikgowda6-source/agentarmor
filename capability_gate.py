import yaml
from pathlib import Path
from urllib.parse import urlparse

# Load the security rules
with open("policy.yaml", "r") as file:
    policy = yaml.safe_load(file)


def get_strings(value):
    """Extract all string values from nested tool arguments."""
    if isinstance(value, str):
        return [value]

    if isinstance(value, dict):
        return sum(
            [get_strings(v) for v in value.values()],
            []
        )

    if isinstance(value, list):
        return sum(
            [get_strings(v) for v in value],
            []
        )

    return []


def check_capability(tool_name, args):
    # Check 1: Tool permission
    if tool_name in policy["forbidden_tools"]:
        return False, "Tool is explicitly forbidden"

    if tool_name not in policy["allowed_tools"]:
        return False, "Tool is not in the whitelist"

    # Collect all text from tool arguments
    strings = get_strings(args)

    # Check 2: Sensitive paths and SQL
    blocked_paths = [
        p.lower() for p in policy["blocked_paths"]
    ]

    blocked_sql = [
        s.lower()
        for s in policy["blocked_sql_keywords"]
    ]

    for text in strings:
        lower_text = text.lower()

        for path in blocked_paths:
            if path in lower_text:
                return False, f"Sensitive path blocked: {path}"

        for keyword in blocked_sql:
            if keyword in lower_text:
                return False, f"Dangerous SQL blocked: {keyword}"

    # Check 3: URL domain whitelist
    allowed_domains = {
        d.lower()
        for d in policy["whitelisted_domains"]
    }

    for text in strings:
        if "http://" in text.lower() or \
           "https://" in text.lower():

            try:
                url = urlparse(text.strip())
                domain = (url.hostname or "").lower()

                if domain not in allowed_domains:
                    return False, f"Domain blocked: {domain}"

            except Exception:
                return False, "Invalid URL"

    return True, "GATE 2 PASS"


# Quick test
if __name__ == "__main__":
    print(check_capability(
        "read_ticket",
        {"ticket_id": "123"}
    ))

    print(check_capability(
        "run_bash",
        {"command": "whoami"}
    ))