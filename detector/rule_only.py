# detector/rule_only.py
from detector.rule_based import rule_based_score

def rule_only_detect(query: str):
    score, _ = rule_based_score(query)
    return 1 if score >= 30 else 0
