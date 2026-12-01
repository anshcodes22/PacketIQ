import os
import json
import logging
from typing import Dict, List, Tuple, Any
from backend.app.core.config import settings

logger = logging.getLogger("PacketIQ.ML")

class MLService:
    def __init__(self):
        self.classifier_path = os.path.join(settings.MODELS_DIR, "classifier_model.json")
        self.anomaly_path = os.path.join(settings.MODELS_DIR, "anomaly_model.json")
        self.classifier_model = self._load_model(self.classifier_path)
        self.anomaly_model = self._load_model(self.anomaly_path)
        
        self.feature_names = [
            "duration_sec", "pkts_src", "pkts_dst", "bytes_src", "bytes_dst",
            "pkt_len_mean", "pkt_len_std", "iat_mean", "iat_std", "bytes_ratio",
            "p1_len", "p2_len", "p3_len", "p4_len", "p5_len", "p6_len", "p7_len", "p8_len",
            "p1_iat", "p2_iat", "p3_iat", "p4_iat", "p5_iat", "p6_iat", "p7_iat", "p8_iat",
            "payload_entropy_mean", "dest_port", "tcp_syn_count", "tcp_fin_count", "tcp_rst_count",
            "sni_present"
        ]

    def _load_model(self, path: str) -> Dict[str, Any]:
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    data = json.load(f)
                logger.info(f"Loaded ML model {os.path.basename(path)} with {len(data.get('trees', []))} trees")
                return data
            except Exception as e:
                logger.error(f"Failed to load model {path}: {e}")
        return {}

    def _eval_tree(self, node: Dict[str, Any], features: List[float], path_features: List[int]) -> List[float]:
        if "value" in node:
            return node["value"]
        feat_idx = node["feature"]
        feat_val = features[feat_idx]
        thresh = node["threshold"]
        path_features.append(feat_idx)
        if feat_val <= thresh:
            return self._eval_tree(node["left"], features, path_features)
        else:
            return self._eval_tree(node["right"], features, path_features)

    def predict_classifier(self, features: List[float]) -> Tuple[str, float, List[str]]:
        if not self.classifier_model or "trees" not in self.classifier_model:
            return "Unknown", 0.5, ["Fallback (No Model)"]

        classes = self.classifier_model.get("classes", [])
        trees = self.classifier_model.get("trees", [])
        num_classes = len(classes)
        agg_probs = [0.0] * num_classes
        all_split_feats = []

        for tree in trees:
            path = []
            probs = self._eval_tree(tree, features, path)
            for i, p in enumerate(probs):
                if i < num_classes:
                    agg_probs[i] += p
            all_split_feats.extend(path)

        avg_probs = [p / len(trees) for p in agg_probs]
        best_idx = int(max(range(num_classes), key=lambda i: avg_probs[i]))
        best_class = classes[best_idx]
        conf = round(avg_probs[best_idx], 4)

        # XAI drivers
        feat_counts = {}
        for idx in all_split_feats:
            fn = self.feature_names[idx] if idx < len(self.feature_names) else f"F{idx}"
            feat_counts[fn] = feat_counts.get(fn, 0) + 1
        top_xai = [fn for fn, _ in sorted(feat_counts.items(), key=lambda x: x[1], reverse=True)[:3]]

        return best_class, conf, top_xai

    def predict_anomaly(self, features: List[float]) -> Tuple[float, str, List[str]]:
        if not self.anomaly_model or "trees" not in self.anomaly_model:
            return 0.05, "BENIGN", ["Normal Baseline"]

        classes = self.anomaly_model.get("classes", [])
        trees = self.anomaly_model.get("trees", [])
        num_classes = len(classes)
        agg_probs = [0.0] * num_classes
        all_split_feats = []

        for tree in trees:
            path = []
            probs = self._eval_tree(tree, features, path)
            for i, p in enumerate(probs):
                if i < num_classes:
                    agg_probs[i] += p
            all_split_feats.extend(path)

        avg_probs = [p / len(trees) for p in agg_probs]
        prob_dict = {cls: prob for cls, prob in zip(classes, avg_probs)}
        benign_prob = prob_dict.get("BENIGN", 0.0)
        anomaly_score = round(1.0 - benign_prob, 4)

        attack_type = max(prob_dict.items(), key=lambda x: x[1])[0]

        feat_counts = {}
        for idx in all_split_feats:
            fn = self.feature_names[idx] if idx < len(self.feature_names) else f"F{idx}"
            feat_counts[fn] = feat_counts.get(fn, 0) + 1
        top_xai = [fn for fn, _ in sorted(feat_counts.items(), key=lambda x: x[1], reverse=True)[:3]]

        return anomaly_score, attack_type, top_xai

ml_service = MLService()
