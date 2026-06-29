import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix

from detector.rule_only import rule_only_detect
from detector.ml_only import ml_only_detect
from detector.hybrid_engine import hybrid_detect

DATASET_PATH = "data/processed/cleaned_dataset.csv"

df = pd.read_csv(DATASET_PATH)

y_true = df["Label"].values
queries = df["Query"].values

def evaluate(model_name, predictions):
    print(f"\n===== {model_name} =====")
    print(classification_report(y_true, predictions, digits=4))
    print("Confusion Matrix:")
    print(confusion_matrix(y_true, predictions))

# ---------------- Rule-Based ----------------
rule_preds = [rule_only_detect(q) for q in queries]
evaluate("Rule-Based Detector", rule_preds)

# ---------------- ML-Based ----------------
ml_preds = [ml_only_detect(q) for q in queries]
evaluate("ML-Based Detector", ml_preds)

# ---------------- Hybrid ----------------
hybrid_preds = [
    1 if hybrid_detect(q)["decision"] == "BLOCK" else 0
    for q in queries
]
evaluate("Hybrid Detector", hybrid_preds)
