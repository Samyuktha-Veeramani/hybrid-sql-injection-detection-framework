import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

# Load YOUR dataset
data = pd.read_csv("../data/Modified_SQL_Dataset.csv")

# Rename for clarity
X = data["Query"].astype(str)
y = data["Label"]

# Character-level TF-IDF (best for SQLi)
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5),
    max_features=8000
)

X_vec = vectorizer.fit_transform(X)

# Train-test split
X_train, X_test, y_train, y_test = train_test_split(
    X_vec, y, test_size=0.2, random_state=42, stratify=y
)

# Logistic Regression model
model = LogisticRegression(max_iter=2000)
model.fit(X_train, y_train)

# Evaluation
y_pred = model.predict(X_test)
print("\n=== Logistic Regression Evaluation ===")
print(classification_report(y_test, y_pred))

# Save model & vectorizer
joblib.dump(model, "lr_model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")

print("\n✅ Model and vectorizer saved successfully.")
