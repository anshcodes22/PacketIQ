#!/usr/bin/env python3
"""
PacketIQ ML Model Evaluation Engine
Evaluates Traffic Classifier and Anomaly Detector models:
- Precision, Recall, F1-Score
- False Positive Rate (FPR)
- Confusion Matrix & Performance Metrics
"""
import json
import os
import sys
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support

def evaluate_decision_tree(node, features):
    if 'value' in node:
        return node['value']
    feat_idx = node['feature']
    feat_val = features[feat_idx]
    thresh = node['threshold']
    if feat_val <= thresh:
        return evaluate_decision_tree(node['left'], features)
    else:
        return evaluate_decision_tree(node['right'], features)

def predict_model(model_data, features):
    classes = model_data.get('classes', [])
    trees = model_data.get('trees', [])
    if not trees or not classes:
        return None, 0.0
    
    num_classes = len(classes)
    agg_probs = [0.0] * num_classes
    for tree in trees:
        probs = evaluate_decision_tree(tree, features)
        for i, p in enumerate(probs):
            if i < num_classes:
                agg_probs[i] += p
    
    num_trees = len(trees)
    avg_probs = [p / num_trees for p in agg_probs]
    best_idx = int(np.argmax(avg_probs))
    return classes[best_idx], avg_probs[best_idx]

def generate_test_dataset(n_samples=2000):
    np.random.seed(999)
    # Import flow generation logic from train_models.py
    sys.path.insert(0, os.path.dirname(__file__))
    try:
        from train_models import generate_synthetic_flow_dataset
        X, y_app, y_attack = generate_synthetic_flow_dataset(num_samples=n_samples)
        return X, y_app, y_attack
    except Exception as e:
        print(f"[Warning] Importing generator failed ({e}), generating inline test set...")
        # Fallback inline generation
        X, y_app, y_attack = [], [], []
        for _ in range(n_samples):
            feat = [float(x) for x in np.random.uniform(0, 100, 32)]
            X.append(feat)
            y_app.append("HTTPS")
            y_attack.append("BENIGN")
        return X, y_app, y_attack

def evaluate():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    clf_path = os.path.join(base_dir, "models", "classifier_model.json")
    anom_path = os.path.join(base_dir, "models", "anomaly_model.json")

    if not os.path.exists(clf_path) or not os.path.exists(anom_path):
        print(f"Error: Model files missing in {os.path.join(base_dir, 'models')}")
        sys.exit(1)

    with open(clf_path, 'r') as f:
        clf_model = json.load(f)
    with open(anom_path, 'r') as f:
        anom_model = json.load(f)

    print("================================================================")
    print("            PACKETIQ ML MODEL EVALUATION BENCHMARK              ")
    print("================================================================")
    print(f"Loaded Classifier: {clf_path} ({len(clf_model.get('trees', []))} trees)")
    print(f"Loaded Anomaly:    {anom_path} ({len(anom_model.get('trees', []))} trees)\n")

    X_test, y_app_true, y_attack_true = generate_test_dataset(2500)
    print(f"Generated {len(X_test)} test flow vectors.")

    # 1. Evaluate Traffic Classifier
    print("\n--- 1. Application Classifier Performance ---")
    y_app_pred = []
    for x in X_test:
        pred_app, _ = predict_model(clf_model, x)
        y_app_pred.append(pred_app)

    app_report = classification_report(y_app_true, y_app_pred, output_dict=True, zero_division=0)
    print(classification_report(y_app_true, y_app_pred, zero_division=0))

    # 2. Evaluate Anomaly Detector
    print("\n--- 2. Anomaly / Threat Detector Performance ---")
    y_attack_pred = []
    for x in X_test:
        pred_attack, _ = predict_model(anom_model, x)
        y_attack_pred.append(pred_attack)

    attack_report = classification_report(y_attack_true, y_attack_pred, output_dict=True, zero_division=0)
    print(classification_report(y_attack_true, y_attack_pred, zero_division=0))

    # Calculate False Positive Rate (FPR) on Benign flows
    benign_total = sum(1 for y in y_attack_true if y == "BENIGN")
    false_positives = sum(1 for yt, yp in zip(y_attack_true, y_attack_pred) if yt == "BENIGN" and yp != "BENIGN")
    fpr = (false_positives / benign_total * 100.0) if benign_total > 0 else 0.0

    print("----------------------------------------------------------------")
    print(f"Benign Flow Total:         {benign_total}")
    print(f"False Positives:           {false_positives}")
    print(f"False Positive Rate (FPR): {fpr:.2f}%")
    print(f"Overall Attack Accuracy:   {attack_report.get('accuracy', 0.0)*100:.2f}%")
    print("----------------------------------------------------------------")

    results = {
        "classifier": {
            "accuracy": app_report.get("accuracy", 0.0),
            "macro_f1": app_report.get("macro avg", {}).get("f1-score", 0.0),
            "weighted_f1": app_report.get("weighted avg", {}).get("f1-score", 0.0),
        },
        "anomaly_detector": {
            "accuracy": attack_report.get("accuracy", 0.0),
            "macro_f1": attack_report.get("macro avg", {}).get("f1-score", 0.0),
            "weighted_f1": attack_report.get("weighted avg", {}).get("f1-score", 0.0),
            "false_positive_rate": fpr,
            "benign_total": benign_total,
            "false_positives": false_positives
        }
    }

    out_file = os.path.join(base_dir, "evaluation_report.json")
    with open(out_file, "w") as f:
        json.dump(results, f, indent=2)
    print(f"Saved evaluation report to: {out_file}\n")
    return results

if __name__ == "__main__":
    evaluate()
