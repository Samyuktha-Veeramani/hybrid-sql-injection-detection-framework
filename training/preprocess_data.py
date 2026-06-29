import pandas as pd
import os

RAW_PATH = "data/raw/sql_injection_dataset.csv"
PROCESSED_PATH = "data/processed/cleaned_dataset.csv"

def preprocess():
    # Create processed directory if it doesn't exist
    os.makedirs("data/processed", exist_ok=True)

    # Load dataset
    df = pd.read_csv(RAW_PATH)

    # Rename columns to standard format
    df = df.rename(columns={
        'Query': 'query',
        'Label': 'label'
    })

    # Keep only required columns
    df = df[['query', 'label']]

    # Normalize query text
    df['query'] = df['query'].astype(str).str.lower().str.strip()

    # Remove empty queries
    df = df[df['query'] != ""]

    # Ensure label is integer
    df['label'] = df['label'].astype(int)

    # Save cleaned dataset
    df.to_csv(PROCESSED_PATH, index=False)

    print("✅ Preprocessing completed successfully")
    print(f"Total samples: {len(df)}")
    print(f"Saved to: {PROCESSED_PATH}")

if __name__ == "__main__":
    preprocess()
