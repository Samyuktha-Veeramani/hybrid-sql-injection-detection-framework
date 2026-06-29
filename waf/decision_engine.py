def hybrid_decision(rule_result, ml_score,
                    rule_threshold=0.4,
                    ml_threshold=0.7,
                    combined_threshold=0.5):

    rule_score = rule_result["rule_score"]
    patterns = rule_result["detected_patterns"]

    # Combined risk score
    combined_score = (rule_score * 0.5) + (ml_score * 0.5)

    high_risk_patterns = {"COMMENT", "SQL_FUNCTION", "UNION_BASED"}

    if (
    rule_score >= rule_threshold
    or ml_score >= ml_threshold
    or combined_score >= combined_threshold
    or any(p in high_risk_patterns for p in patterns)
):

        return {
            "decision": "BLOCK",
            "reason": "Hybrid SQL injection detected",
            "rule_score": rule_score,
            "ml_score": ml_score,
            "combined_score": combined_score,
            "patterns": patterns
        }

    return {
        "decision": "ALLOW",
        "reason": "Request appears safe",
        "rule_score": rule_score,
        "ml_score": ml_score,
        "combined_score": combined_score,
        "patterns": patterns
    }
