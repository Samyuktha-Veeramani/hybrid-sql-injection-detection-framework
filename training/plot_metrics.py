import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np

# ====== EXACT METRICS FROM YOUR PROJECT ======
accuracy = 0.9955
precision = 0.9982
recall = 0.9895
f1_score = 0.9939

confusion_matrix = np.array([
    [19517, 20],
    [119, 11262]
])

# ====== CONFUSION MATRIX ======
plt.figure(figsize=(6, 5))
sns.heatmap(
    confusion_matrix,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Benign", "Malicious"],
    yticklabels=["Benign", "Malicious"]
)

plt.xlabel("Predicted Label")
plt.ylabel("Actual Label")
plt.title("Confusion Matrix – SQL Injection Detection")
plt.tight_layout()
plt.savefig("confusion_matrix.png", dpi=300)
plt.show()

# ====== METRICS BAR CHART ======
metrics = ["Accuracy", "Precision", "Recall", "F1-score"]
values = [accuracy, precision, recall, f1_score]

plt.figure(figsize=(7, 5))
bars = plt.bar(metrics, values)

plt.ylim(0.95, 1.0)
plt.ylabel("Score")
plt.title("Performance Metrics of SQL Injection Detection Model")

for bar, value in zip(bars, values):
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        value - 0.005,
        f"{value:.4f}",
        ha="center",
        fontsize=10
    )

plt.tight_layout()
plt.savefig("model_performance_metrics.png", dpi=300)
plt.show()
