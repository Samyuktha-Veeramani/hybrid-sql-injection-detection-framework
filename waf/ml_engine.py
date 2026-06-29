import joblib

# Load model & vectorizer once (performance)
model = joblib.load("models/lr_model.pkl")
vectorizer = joblib.load("models/vectorizer.pkl")

def analyze_with_ml(payload: str):
    """
    Returns probability of SQL injection
    """
    if not payload:
        return 0.0

    payload = payload.lower()
    X = vectorizer.transform([payload])
    probability = model.predict_proba(X)[0][1]  # P(malicious)

    return float(probability)
