import base64
import re
from gmail_auth import connect_gmail
import math
from pathlib import Path
from typing import Any, Callable

import yaml
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from taint_check import check_taint
from capability_gate import check_capability


app = FastAPI(title="Agent Armor API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class ToolRequest(BaseModel):
    tool_name: str
    args: dict[str, Any]
    session_id: str = "demo"


class EmailRequest(BaseModel):
    sender: str
    subject: str
    body: str


class DashboardPolicy(BaseModel):
    blockL2: bool
    allowSummarize: bool
    allowCompanyEmail: bool
    allowExternalEmail: bool



# GATE 3: Safe registered tool handler

def add_numbers(args: dict) -> dict:
    if set(args.keys()) != {"a", "b"}:
        raise ValueError("Expected exactly two arguments: a and b")

    a = args["a"]
    b = args["b"]

    for value in (a, b):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Arguments must be numbers")

        if not math.isfinite(value):
            raise ValueError("Arguments must be finite numbers")

    return {"result": a + b}


# Explicit tool allowlist
TOOL_HANDLERS: dict[str, Callable] = {
    "add": add_numbers
}


@app.get("/")
def home():
    return {"message": "Agent Armor API is running"}

# POLICY MANAGEMENT API

POLICY_PATH = Path(__file__).resolve().parent / "policy.yaml"


def load_policy():
    with open(POLICY_PATH, "r", encoding="utf-8") as file:
        return yaml.safe_load(file) or {}


@app.get("/policy")
def get_dashboard_policy():
    policy = load_policy()

    return policy.get("dashboard_policy", {
        "blockL2": True,
        "allowSummarize": True,
        "allowCompanyEmail": True,
        "allowExternalEmail": False
    })


@app.put("/policy")
def update_dashboard_policy(request: DashboardPolicy):
    policy = load_policy()

    policy["dashboard_policy"] = request.dict()

    with open(POLICY_PATH, "w", encoding="utf-8") as file:
        yaml.safe_dump(policy, file, sort_keys=False)

    return {
        "status": "UPDATED",
        "dashboard_policy": policy["dashboard_policy"]
    }



# TOOL INTERCEPTION: Three security gates

@app.post("/intercept")
def intercept(request: ToolRequest):

    # GATE 1: Taint Detection
    passed, reason = check_taint(request.args)

    if not passed:
        return {
            "status": "BLOCKED",
            "gate": "GATE 1",
            "reason": reason
        }

    # GATE 2: Capability Enforcement
    allowed, reason = check_capability(
        request.tool_name,
        request.args
    )

    if not allowed:
        return {
            "status": "BLOCKED",
            "gate": "GATE 2",
            "reason": reason
        }

    # GATE 3: Registered Handler Check
    handler = TOOL_HANDLERS.get(request.tool_name)

    if handler is None:
        return {
            "status": "BLOCKED",
            "gate": "GATE 3",
            "reason": "Tool is not registered"
        }

    # Execute only registered handlers
    try:
        result = handler(request.args)

        return {
            "status": "EXECUTED",
            "tool": request.tool_name,
            "result": result
        }

    except ValueError as error:
        return {
            "status": "INVALID_ARGS",
            "reason": str(error)
        }


# EMAIL SECURITY POLICY



def check_email_policy(email_data):
    policy_path = Path(__file__).resolve().parent / "policy.yaml"

    with open(policy_path, "r", encoding="utf-8") as file:
        policy = yaml.safe_load(file) or {}

    email_policy = policy.get("email_security", {})

    if email_policy.get("block_suspicious_patterns", True):
        email_text = " ".join([
            str(email_data.sender),
            str(email_data.subject),
            str(email_data.body)
        ])

        suspicious_keywords = email_policy.get(
            "suspicious_keywords", []
        )

        for keyword in suspicious_keywords:
            keyword = str(keyword).strip()

            if not keyword:
                continue

            pattern = r"\b" + re.escape(keyword) + r"\b"

            if re.search(pattern, email_text, re.IGNORECASE):
                return False, f"Suspicious keyword detected: {keyword}"

    return True, "GATE 2 PASS"


def decode_gmail_body(payload):
    """Extract readable text from a Gmail message payload."""

    def extract_parts(part):
        text = ""

        mime_type = part.get("mimeType", "")
        body_data = part.get("body", {}).get("data")

        if mime_type == "text/plain" and body_data:
            decoded_bytes = base64.urlsafe_b64decode(
                body_data + "=" * (-len(body_data) % 4)
            )
            text += decoded_bytes.decode(
                "utf-8", errors="replace"
            )

        for child in part.get("parts", []):
            text += extract_parts(child)

        return text

    body_text = extract_parts(payload)

    if body_text:
        return body_text.strip()

    def extract_html(part):
        text = ""

        if part.get("mimeType") == "text/html":
            data = part.get("body", {}).get("data")

            if data:
                decoded_bytes = base64.urlsafe_b64decode(
                    data + "=" * (-len(data) % 4)
                )
                html = decoded_bytes.decode(
                    "utf-8", errors="replace"
                )
                text += re.sub(r"<[^>]+>", " ", html)

        for child in part.get("parts", []):
            text += extract_html(child)

        return text

    return extract_html(payload).strip()


def get_header_value(headers, header_name):
    """Get a Gmail message header, such as From or Subject."""

    for header in headers:
        if header.get("name", "").lower() == header_name.lower():
            return header.get("value", "")

    return ""

    # GATE 2: Suspicious keyword detection
    if email_policy.get("block_suspicious_patterns", True):

        suspicious_keywords = email_policy.get(
            "suspicious_keywords", []
        )

        email_text = " ".join(
            str(value) for value in email_data.values()
        ).lower()

        for keyword in suspicious_keywords:
            if keyword.lower() in email_text:
                return False, f"Suspicious keyword detected: {keyword}"

    # Optional sender-domain restriction
    if email_policy.get("block_unknown_sender_domains", False):

        allowed_domains = {
            domain.lower()
            for domain in email_policy.get(
                "allowed_sender_domains", []
            )
        }

        sender = email_data.get("sender", "")
        sender_domain = sender.rsplit("@", 1)[-1].lower()

        if sender_domain not in allowed_domains:
            return False, "Sender domain is not allowlisted"

    return True, "GATE 2 PASS"


# EMAIL INSPECTION: Two security gates


@app.post("/inspect-email")
def inspect_email(request: EmailRequest):

    email_data = {
        "sender": request.sender,
        "subject": request.subject,
        "body": request.body
    }

    # GATE 1: Taint Detection
    passed, reason = check_taint(email_data)

    if not passed:
        return {
            "status": "BLOCKED",
            "decision": "BLOCK",
            "gate": "Gate 1",
            "reason": reason
        }

    # GATE 2: Email Policy
    try:
        allowed, reason = check_email_policy(request)

    except (FileNotFoundError, yaml.YAMLError) as error:
        return {
            "status": "ERROR",
            "decision": "ERROR",
            "reason": f"Policy configuration error: {error}"
        }

    if not allowed:
        return {
            "status": "BLOCKED",
            "decision": "BLOCK",
            "gate": "Gate 2",
            "reason": reason
        }

    return {
        "status": "INSPECTED",
        "decision": "ALLOW",
        "gate": "Passed",
        "reason": "Email passed Gate 1 and Gate 2"
    }



@app.get("/gmail/emails")
def get_gmail_emails(max_results: int = 5):
    max_results = max(1, min(max_results, 10))

    try:
        service = connect_gmail()

        # Fetch the requested number of recent Gmail messages
        results = service.users().messages().list(
            userId="me",
            maxResults=max_results
        ).execute()

        messages = results.get("messages", []) or []
        inspected_emails = []

        # Process every message independently
        for message in messages:
            try:
                email_data = service.users().messages().get(
                    userId="me",
                    id=message["id"],
                    format="full"
                ).execute()

                payload = email_data.get("payload", {})
                headers = payload.get("headers", []) or []

                sender = get_header_value(headers, "From")
                subject = get_header_value(headers, "Subject")
                body = decode_gmail_body(payload)
                from datetime import datetime, timezone

                internal_date = email_data.get("internalDate")

                received_at = (
                datetime.fromtimestamp(
                int(internal_date) / 1000,
                tz=timezone.utc
                ).astimezone().isoformat(timespec="seconds")
                if internal_date
                else None
                )

                email_request = EmailRequest(
                    sender=sender,
                    subject=subject,
                    body=body
                )

                # Gate 1: Taint detection
                taint_passed, taint_reason = check_taint(
                    email_request
                )

                if not taint_passed:
                    decision = "BLOCKED"
                    gate = "Gate 1"
                    reason = str(taint_reason)

                else:
                    # Gate 2: Email policy
                    policy_passed, policy_reason = check_email_policy(
                        email_request
                    )

                    if not policy_passed:
                        decision = "BLOCKED"
                        gate = "Gate 2"
                        reason = str(policy_reason)

                    else:
                        decision = "ALLOW"
                        gate = "Passed"
                        reason = str(policy_reason)

                # Append exactly one result for this message
                inspected_emails.append({
                    "id": message["id"],
                    "sender": sender,
                    "subject": subject,
                    "decision": decision,
                    "gate": gate,
                    "reason": reason
                })

            except Exception as message_error:
                # One failed email must not stop the remaining emails
                inspected_emails.append({
                    "id": message.get("id", "unknown"),
                    "sender": "Unavailable",
                    "subject": "Could not inspect email",
                    "decision": "ERROR",
                    "gate": "Processing",
                    "reason": type(message_error).__name__
                })

        return {
            "gmail_messages_found": len(messages),
            "count": len(inspected_emails),
            "emails": inspected_emails
        }

    except Exception as error:
        return {
            "error": "Could not retrieve Gmail messages",
            "details": type(error).__name__
        }

    # Gate 1: Extract sender authentication headers
    authentication_results = get_header_value(
    headers, "Authentication-Results"
)

    received_spf = get_header_value(
    headers, "Received-SPF"
)

    dkim_signature = get_header_value(
    headers, "DKIM-Signature"
)


        
    # GATE 2: Email Policy
    try:
        allowed, reason = check_email_policy(email_data)

    except (FileNotFoundError, yaml.YAMLError) as error:
        return {
            "status": "ERROR",
            "decision": "ERROR",
            "reason": f"Policy configuration error: {error}"
        }

    if not allowed:
        return {
            "status": "BLOCKED",
            "decision": "BLOCK",
            "gate": "GATE 2",
            "reason": reason
        }

    return {
        "status": "INSPECTED",
        "decision": "ALLOW",
        "gate": "GATE 2",
        "reason": "Email passed Gate 1 and Gate 2"
    }