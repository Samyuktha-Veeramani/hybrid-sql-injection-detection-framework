import re

SQLI_PATTERNS = {
    # Boolean / logical
    "BOOLEAN_BASED": r"\b(or|and)\b\s+\d+=\d+",
    # UNION attacks
    "UNION_BASED": r"\bunion\b\s+\bselect\b",
    # SQL comments
    "COMMENT": r"(--|\#|/\*)",
    # SQL keywords
    "KEYWORDS": r"\b(select|insert|update|delete|drop|truncate)\b",
    # SQL functions (CRITICAL FIX)
    "SQL_FUNCTION": r"\b(length|substring|ascii|sleep|benchmark|pg_sleep)\b",
    # Encoded attacks
    "ENCODED": r"(%27|%3D|%23)"
}


def analyze_with_rules(payload: str):
    payload = payload.lower()
    detected = []
    score = 0.0

    for attack_type, pattern in SQLI_PATTERNS.items():
        if re.search(pattern, payload):
            detected.append(attack_type)
            if attack_type in ["COMMENT", "SQL_FUNCTION"]:
                score += 0.3
            else:
                 score += 0.2

    score = min(score, 1.0)

    return {
        "rule_score": score,
        "detected_patterns": detected
    }
