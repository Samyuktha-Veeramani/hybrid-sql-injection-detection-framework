import pandas as pd
from detector.hybrid_engine import hybrid_detect

df = pd.read_csv("data/processed/cleaned_dataset.csv")

blocked = 0
allowed = 0

for q in df["query"].head(1000):
    result = hybrid_detect(q)
    if result["decision"] == "BLOCK":
        blocked += 1
    else:
        allowed += 1

print("Blocked:", blocked)
print("Allowed:", allowed)
