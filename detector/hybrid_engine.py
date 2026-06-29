# detector/hybrid_engine.py
from detector.rule_based import rule_based_score
from detector.ml_detector import ml_predict_probability

def hybrid_detect(query: str):
    rule_score, matched_rules = rule_based_score(query)
    ml_prob = ml_predict_probability(query)

    rule_score = min(rule_score, 100)
    ml_score = int(ml_prob * 100)

    threat_score = int(0.4 * rule_score + 0.6 * ml_score)

    if threat_score >= 60:
        decision = "BLOCK"
        confidence = "High"
    elif threat_score >= 30:
        decision = "LOG_ONLY"
        confidence = "Medium"
    else:
        decision = "ALLOW"
        confidence = "Low"

    return {
        "decision": decision,
        "threat_score": threat_score,
        "rule_score": rule_score,
        "ml_probability": round(ml_prob, 2),
        "confidence": confidence,
        "matched_rules": matched_rules
    }
