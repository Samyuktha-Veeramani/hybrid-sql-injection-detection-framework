# detector/ml_only.py
from detector.ml_detector import ml_predict_probability

def ml_only_detect(query: str):
    prob = ml_predict_probability(query)
    return 1 if prob >= 0.5 else 0
