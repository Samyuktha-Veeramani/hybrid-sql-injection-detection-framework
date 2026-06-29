import re

def extract_features(query: str):
    query = query.lower()

    features = []

    # Query length
    features.append(len(query))

    # Keyword frequency
    keywords = [
        "select", "union", "insert", "update", "delete",
        "drop", "or", "and", "sleep", "--", ";"
    ]

    for kw in keywords:
        features.append(query.count(kw))

    # Special characters
    features.append(len(re.findall(r"[\'\";#=]", query)))

    # Boolean logic pattern
    features.append(1 if re.search(r"\bor\b\s+\d+=\d+", query) else 0)

    # Comment usage
    features.append(1 if "--" in query else 0)

    return features
