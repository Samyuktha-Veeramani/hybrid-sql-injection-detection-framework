# detector/ml_detector.py
import numpy as np
from joblib import load
from detector.feature_extractor import extract_features

# Load trained ML model (joblib)
model = load("model/sqli_model.joblib")

def ml_predict_probability(query: str):
    try:
        features = extract_features(query)
        features = np.array(features).reshape(1, -1)
        return model.predict_proba(features)[0][1]
    except Exception as e:
        # Fail-safe: system availability > ML failure
        return 0.0
