# detector/rule_based.py
import re

RULES = {
    r"or\s+1=1": 20,
    r"union\s+select": 30,
    r"--": 10,
    r";": 5,
    r"drop\s+table": 40,
    r"insert\s+into": 15,
    r"delete\s+from": 15,
    r"update\s+\w+": 15
}

def rule_based_score(query: str):
    score = 0
    matched_rules = []

    q = query.lower()

    for pattern, weight in RULES.items():
        if re.search(pattern, q):
            score += weight
            matched_rules.append(pattern)

    return score, matched_rules
