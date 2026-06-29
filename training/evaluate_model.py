import pandas as pd
import joblib
from detector.feature_extractor import extract_features
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# Load dataset
DATASET_PATH = "data/processed/cleaned_dataset.csv"
df = pd.read_csv(DATASET_PATH)

# Load trained model
model = joblib.load("model/sqli_model.pkl")

# Feature extraction
X = df["query"].apply(extract_features).tolist()
y_true = df["label"].tolist()

# Predictions
y_pred = model.predict(X)

# Metrics
accuracy = accuracy_score(y_true, y_pred)
precision = precision_score(y_true, y_pred)
recall = recall_score(y_true, y_pred)
f1 = f1_score(y_true, y_pred)
cm = confusion_matrix(y_true, y_pred)

print("📊 MODEL EVALUATION RESULTS")
print("-" * 40)
print(f"Accuracy  : {accuracy:.4f}")
print(f"Precision : {precision:.4f}")
print(f"Recall    : {recall:.4f}")
print(f"F1-score  : {f1:.4f}")

print("\nConfusion Matrix:")
print(cm)

print("\nDetailed Classification Report:")
print(classification_report(y_true, y_pred))
