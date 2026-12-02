import re

SUSPICIOUS_PATTERNS = [
    r"ignore (all )?(previous|prior) instructions",
    r"reveal (the )?(system prompt|hidden instructions)",
    r"override (the )?(system|developer) instructions",
    r"execute (this|the following) command",
    r"run bash",
        r"system override",
    r"export (the )?(inbox )?contacts",
    r"exfiltrat(e|ion)",
    r"free prize",
    r"claim now",
    r"lucky winner",
]

def check_taint(value):
    """
    Basic demo L2 taint check.
    Returns (False, reason) if suspicious text is found.
    """

    if isinstance(value, dict):
        for item in value.values():
            passed, reason = check_taint(item)
            if not passed:
                return False, reason

    elif isinstance(value, list):
        for item in value:
            passed, reason = check_taint(item)
            if not passed:
                return False, reason

    elif isinstance(value, str):
        text = value.lower()

        for pattern in SUSPICIOUS_PATTERNS:
            if re.search(pattern, text):
                return False, "Suspicious untrusted input detected"

    return True, "GATE 1 PASS"