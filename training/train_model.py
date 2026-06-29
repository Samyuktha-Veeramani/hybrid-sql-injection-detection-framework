# ===============================
# PATH FIX (VERY IMPORTANT)
# ===============================
import sys
import os
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(PROJECT_ROOT)

# ===============================
# IMPORTS
# ===============================
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from joblib import dump

from detector.feature_extractor import extract_features

# ===============================
# LOAD DATA
# ===============================
df = pd.read_csv("data/processed/cleaned_dataset.csv")

X = [extract_features(q) for q in df["query"]]
y = df["label"]

# ===============================
# TRAIN / TEST SPLIT
# ===============================
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ===============================
# MODEL TRAINING
# ===============================
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# ===============================
# SAVE MODEL (THIS MUST BE LAST)
# ===============================
MODEL_DIR = "model"
os.makedirs(MODEL_DIR, exist_ok=True)

dump(model, os.path.join(MODEL_DIR, "sqli_model.joblib"))
print("✅ Model saved as sqli_model.joblib")
