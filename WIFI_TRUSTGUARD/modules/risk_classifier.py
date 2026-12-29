"""
Module 6: AI-Based Risk Classification
Uses Scikit-learn Random Forest, Pandas, NumPy, and Joblib to classify
scanned Wi-Fi networks into Low, Medium, or High potential risk.

IMPORTANT HONESTY / LIMITATION NOTICE:
  Because no real-world labelled Wi-Fi attack dataset is included in this
  college mini-project, this model is trained on CLEARLY LABELLED SYNTHETIC
  DEMONSTRATION DATA stored at `data/synthetic_training_data.csv`.
  Holdout accuracy on synthetic data does NOT prove real-world attack
  detection accuracy and cannot guarantee network safety.
"""

from datetime import datetime
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from config import DATA_DIR

DEFAULT_MODEL_PATH = DATA_DIR / "risk_model.joblib"
DEFAULT_DATASET_PATH = DATA_DIR / "synthetic_training_data.csv"

FEATURE_COLUMNS = [
    "security_level",
    "is_open",
    "is_weak_legacy",
    "is_duplicate_ssid",
    "has_duplicate_mismatch",
    "has_unexpected_fp_change",
    "is_hidden",
    "signal_strength",
]

FEATURE_DESCRIPTIONS = {
    "security_level": "Encryption tier score: 0=Open, 1=Weak/Legacy (WEP/WPA/TKIP), 2=Standard (WPA2/OWE), 3=Strong (WPA3).",
    "is_open": "1 if the network has no link-layer encryption (Open / None); otherwise 0.",
    "is_weak_legacy": "1 if using legacy/weak encryption (WEP, WPA, or TKIP); otherwise 0.",
    "is_duplicate_ssid": "1 if 2+ unique BSSIDs share this SSID (informational on its own); otherwise 0.",
    "has_duplicate_mismatch": "1 if duplicate SSID access points differ in security tier or cipher; otherwise 0.",
    "has_unexpected_fp_change": "1 if Module 5 recorded an unexpected SSID/security/cipher change on the same BSSID.",
    "is_hidden": "1 if the network does not broadcast its SSID (weak contextual signal only); otherwise 0.",
    "signal_strength": "Signal strength percentage (0–100); defaults to 50 if unavailable.",
}

RISK_LABELS = ["Low", "Medium", "High"]

SYNTHETIC_DATA_LABEL = (
    "Synthetic demonstration data (generated programmatically; NOT real-world validated attack data)"
)

MODEL_DISCLAIMER = (
    "This Random Forest model is trained on synthetic demonstration data for educational purposes. "
    "High accuracy on synthetic test rows does NOT prove real-world attack detection performance, "
    "and predictions cannot guarantee that a network is safe or compromised."
)


def generate_synthetic_dataset(
    n_samples_per_class: int = 200,
    random_state: int = 42,
    save_path: Path | str | None = DEFAULT_DATASET_PATH,
) -> pd.DataFrame:
    """
    Generate a balanced, clearly labelled synthetic dataset for demonstrating
    Random Forest training and Low / Medium / High risk classification.

    Rule patterns encoded (consistent with Modules 4 & 5):
      - Low: Standard/Strong security (WPA2/WPA3), no open/weak encryption,
             no duplicate security mismatch, no unexpected fingerprint change.
             (Matching duplicate SSIDs for mesh/dual-band routers remain Low.)
      - Medium: Standalone Open/Unsecured, legacy weak encryption (WEP/WPA/TKIP),
                duplicate cipher mismatch, OR a single unexpected fingerprint change
                on an otherwise standard network.
      - High: Duplicate SSID security mismatch (e.g., Open alongside WPA2), OR
              unexpected fingerprint change combined with Open/Weak encryption
              or duplicate mismatch.
    """
    rng = np.random.default_rng(random_state)
    rows = []

    # 1. LOW RISK examples (including legitimate mesh/dual-band matching duplicate SSIDs)
    for _ in range(n_samples_per_class):
        security_level = int(rng.choice([2, 3], p=[0.7, 0.3]))
        is_duplicate = int(rng.random() < 0.35)
        is_hidden = int(rng.random() < 0.10)
        signal = int(rng.integers(20, 101))
        rows.append(
            {
                "security_level": security_level,
                "is_open": 0,
                "is_weak_legacy": 0,
                "is_duplicate_ssid": is_duplicate,
                "has_duplicate_mismatch": 0,
                "has_unexpected_fp_change": 0,
                "is_hidden": is_hidden,
                "signal_strength": signal,
                "risk_label": "Low",
                "data_source": "synthetic_demonstration",
            }
        )

    # 2. MEDIUM RISK examples (standalone Open, weak/legacy, or single unexpected change)
    for _ in range(n_samples_per_class):
        scenario = rng.choice(["open", "weak", "unexpected_fp", "dup_mismatch_mild"], p=[0.35, 0.35, 0.20, 0.10])
        is_hidden = int(rng.random() < 0.12)
        signal = int(rng.integers(15, 101))

        if scenario == "open":
            row = (0, 1, 0, int(rng.random() < 0.15), 0, 0)
        elif scenario == "weak":
            row = (1, 0, 1, int(rng.random() < 0.15), 0, 0)
        elif scenario == "unexpected_fp":
            # Single unexpected fingerprint change on a standard/strong AP
            row = (int(rng.choice([2, 3])), 0, 0, int(rng.random() < 0.25), 0, 1)
        else:
            # Mild duplicate mismatch on standard/strong APs without open/weak exposure
            row = (2, 0, 0, 1, 1, 0)

        rows.append(
            {
                "security_level": row[0],
                "is_open": row[1],
                "is_weak_legacy": row[2],
                "is_duplicate_ssid": row[3],
                "has_duplicate_mismatch": row[4],
                "has_unexpected_fp_change": row[5],
                "is_hidden": is_hidden,
                "signal_strength": signal,
                "risk_label": "Medium",
                "data_source": "synthetic_demonstration",
            }
        )

    # 3. HIGH RISK examples (multiple risk indicators / mismatch with exposure)
    for _ in range(n_samples_per_class):
        scenario = rng.choice(
            ["open_dup_mismatch", "weak_dup_mismatch", "open_unexpected", "weak_unexpected", "dup_and_unexpected"],
            p=[0.30, 0.20, 0.20, 0.15, 0.15],
        )
        is_hidden = int(rng.random() < 0.15)
        signal = int(rng.integers(25, 101))

        if scenario == "open_dup_mismatch":
            row = (0, 1, 0, 1, 1, int(rng.random() < 0.35))
        elif scenario == "weak_dup_mismatch":
            row = (1, 0, 1, 1, 1, int(rng.random() < 0.30))
        elif scenario == "open_unexpected":
            row = (0, 1, 0, int(rng.random() < 0.4), 0, 1)
        elif scenario == "weak_unexpected":
            row = (1, 0, 1, int(rng.random() < 0.4), 0, 1)
        else:
            row = (int(rng.choice([0, 1, 2])), 0, 0, 1, 1, 1)
            if row[0] == 0:
                row = (0, 1, 0, 1, 1, 1)
            elif row[0] == 1:
                row = (1, 0, 1, 1, 1, 1)

        rows.append(
            {
                "security_level": row[0],
                "is_open": row[1],
                "is_weak_legacy": row[2],
                "is_duplicate_ssid": row[3],
                "has_duplicate_mismatch": row[4],
                "has_unexpected_fp_change": row[5],
                "is_hidden": is_hidden,
                "signal_strength": signal,
                "risk_label": "High",
                "data_source": "synthetic_demonstration",
            }
        )

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=random_state).reset_index(drop=True)

    if save_path is not None:
        path = Path(save_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(path, index=False)

    return df


def train_and_save_model(
    model_path: Path | str = DEFAULT_MODEL_PATH,
    dataset_path: Path | str = DEFAULT_DATASET_PATH,
    n_samples_per_class: int = 200,
    random_state: int = 42,
) -> dict:
    """
    Generate synthetic training data, train a Random Forest classifier,
    evaluate it on a synthetic holdout split, and save the bundle with Joblib.
    """
    df = generate_synthetic_dataset(
        n_samples_per_class=n_samples_per_class,
        random_state=random_state,
        save_path=dataset_path,
    )

    X = df[FEATURE_COLUMNS]
    y = df["risk_label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=random_state,
        stratify=y,
    )

    model = RandomForestClassifier(
        n_estimators=120,
        max_depth=8,
        random_state=random_state,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    report = classification_report(
        y_test,
        y_pred,
        labels=RISK_LABELS,
        output_dict=True,
        zero_division=0,
    )
    matrix = confusion_matrix(y_test, y_pred, labels=RISK_LABELS).tolist()

    importances = sorted(
        [
            {"feature": col, "importance": round(float(imp), 4), "description": FEATURE_DESCRIPTIONS[col]}
            for col, imp in zip(FEATURE_COLUMNS, model.feature_importances_)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    metadata = {
        "algorithm": "Random Forest Classifier (Scikit-learn)",
        "data_source": SYNTHETIC_DATA_LABEL,
        "is_synthetic_data": True,
        "dataset_path": str(dataset_path),
        "model_path": str(model_path),
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "feature_columns": FEATURE_COLUMNS,
        "feature_descriptions": FEATURE_DESCRIPTIONS,
        "classes": RISK_LABELS,
        "training_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "total_samples": int(len(df)),
        "synthetic_holdout_accuracy": round(acc, 4),
        "confusion_matrix": {
            "labels": RISK_LABELS,
            "matrix": matrix,
        },
        "classification_report": {
            label: {
                "precision": round(float(report[label]["precision"]), 4),
                "recall": round(float(report[label]["recall"]), 4),
                "f1_score": round(float(report[label]["f1-score"]), 4),
            }
            for label in RISK_LABELS
        },
        "feature_importances": importances,
        "disclaimer": MODEL_DISCLAIMER,
    }

    bundle = {
        "model": model,
        "metadata": metadata,
    }

    target = Path(model_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, target)

    return metadata


def load_model_bundle(
    model_path: Path | str = DEFAULT_MODEL_PATH,
    auto_train: bool = True,
) -> dict:
    """Load the saved Joblib model bundle, training one automatically if missing."""
    path = Path(model_path)
    if not path.exists():
        if not auto_train:
            raise FileNotFoundError(f"Risk model file not found at {path}")
        train_and_save_model(model_path=path)

    bundle = joblib.load(path)
    if not isinstance(bundle, dict) or "model" not in bundle or "metadata" not in bundle:
        if not auto_train:
            raise ValueError("Invalid risk model bundle format.")
        train_and_save_model(model_path=path)
        bundle = joblib.load(path)

    return bundle


def get_model_info(model_path: Path | str = DEFAULT_MODEL_PATH) -> dict:
    """Return model metadata without running any scan or prediction."""
    bundle = load_model_bundle(model_path=model_path, auto_train=True)
    return bundle["metadata"]


def _security_level_from_network(net: dict) -> tuple[int, int, int, list[str]]:
    """
    Map a scanned network's security characteristics to numeric features.
    Returns: (security_level, is_open, is_weak_legacy, missing_notes)
    """
    missing_notes = []
    tier = (net.get("security_tier") or "").strip().lower()
    is_open = 1 if net.get("is_open") else 0
    is_weak = 1 if net.get("is_weak") else 0

    if is_open:
        return (0, 1, 0, missing_notes)
    if is_weak or "weak / legacy" in tier:
        return (1, 0, 1, missing_notes)
    if "wpa3" in tier:
        return (3, 0, 0, missing_notes)
    if "wpa2" in tier or "enhanced open" in tier or "other" in tier:
        return (2, 0, 0, missing_notes)

    # Fallback when authentication/encryption was missing from the scan
    missing_notes.append("Security type was unavailable; used cautious neutral tier (1).")
    return (1, 0, 0, missing_notes)


def extract_features(net: dict) -> tuple[dict, list[str]]:
    """
    Safely extract the 8 numeric model features from one enriched network dict.
    Handles missing fields gracefully and returns (feature_dict, missing_notes).
    """
    net = net or {}
    security_level, is_open, is_weak_legacy, missing_notes = _security_level_from_network(net)

    indicators = net.get("indicators") or []
    indicator_codes = {ind.get("code") for ind in indicators if isinstance(ind, dict)}

    is_duplicate_ssid = 1 if net.get("is_duplicate_ssid") else 0
    has_duplicate_mismatch = (
        1
        if ("DUPLICATE_SECURITY_MISMATCH" in indicator_codes or "DUPLICATE_CIPHER_MISMATCH" in indicator_codes)
        else 0
    )

    fp = net.get("fingerprint") or {}
    has_unexpected_fp_change = 1 if fp.get("status") == "unexpected_change" else 0
    is_hidden = 1 if net.get("is_hidden") else 0

    raw_signal = net.get("signal_percent")
    if isinstance(raw_signal, (int, float)) and not np.isnan(raw_signal):
        signal_strength = int(max(0, min(100, raw_signal)))
    else:
        signal_strength = 50
        missing_notes.append("Signal strength was unavailable; substituted neutral default (50%).")

    features = {
        "security_level": security_level,
        "is_open": is_open,
        "is_weak_legacy": is_weak_legacy,
        "is_duplicate_ssid": is_duplicate_ssid,
        "has_duplicate_mismatch": has_duplicate_mismatch,
        "has_unexpected_fp_change": has_unexpected_fp_change,
        "is_hidden": is_hidden,
        "signal_strength": signal_strength,
    }
    return features, missing_notes


def _explain_prediction(net: dict, features: dict, risk_level: str, missing_notes: list[str]) -> list[str]:
    """Generate clear, honest human-readable reasons behind the model's prediction."""
    reasons = []

    if features["is_open"]:
        reasons.append("Open / Unsecured network (no link-layer encryption detected).")
    elif features["is_weak_legacy"]:
        reasons.append(
            f"Uses weak/legacy encryption ({net.get('security_tier') or 'WEP/WPA/TKIP'})."
        )
    elif features["security_level"] == 3:
        reasons.append("Uses strong WPA3 encryption.")
    elif features["security_level"] == 2:
        reasons.append("Uses standard WPA2 / protected encryption.")

    if features["has_duplicate_mismatch"]:
        reasons.append(
            "Duplicate SSID has a security or encryption mismatch across access points."
        )
    elif features["is_duplicate_ssid"]:
        reasons.append(
            "Duplicate SSID has matching security settings (informational; common in mesh/dual-band setups)."
        )

    if features["has_unexpected_fp_change"]:
        reasons.append(
            "Module 5 detected an unexpected SSID/security/cipher change compared to previous SQLite records."
        )
    else:
        fp_status = (net.get("fingerprint") or {}).get("status")
        if fp_status == "normal_change":
            reasons.append(
                "Only normal signal or channel fluctuations were observed since the previous scan."
            )
        elif fp_status == "unchanged":
            reasons.append("Matches previous recorded fingerprint in SQLite.")

    if features["is_hidden"]:
        reasons.append("SSID is hidden (minor contextual feature; not proof of malicious activity).")

    for note in missing_notes:
        reasons.append(f"Data note: {note}")

    if not reasons:
        reasons.append(f"Model assigned {risk_level} risk based on combined network features.")

    return reasons


def classify_networks(
    networks: list[dict],
    model_path: Path | str = DEFAULT_MODEL_PATH,
) -> dict:
    """
    Classify a list of enriched networks (from Modules 2, 4, and 5) into Low, Medium,
    or High potential risk using the saved Random Forest model.
    """
    bundle = load_model_bundle(model_path=model_path, auto_train=True)
    model = bundle["model"]
    metadata = bundle["metadata"]
    model_classes = list(model.classes_)

    if not networks:
        return {
            "networks": [],
            "risk_summary": {
                "low_count": 0,
                "medium_count": 0,
                "high_count": 0,
                "total_classified": 0,
                "data_source": metadata["data_source"],
                "is_synthetic_data": True,
                "synthetic_holdout_accuracy": metadata["synthetic_holdout_accuracy"],
                "trained_at": metadata["trained_at"],
                "disclaimer": MODEL_DISCLAIMER,
            },
        }

    feature_rows = []
    missing_notes_list = []
    for net in networks:
        feats, m_notes = extract_features(net)
        feature_rows.append(feats)
        missing_notes_list.append(m_notes)

    X_df = pd.DataFrame(feature_rows, columns=FEATURE_COLUMNS)
    predictions = model.predict(X_df)
    probabilities = model.predict_proba(X_df)

    counts = {"Low": 0, "Medium": 0, "High": 0}
    enriched_networks = []

    for net, feats, m_notes, pred, prob_row in zip(
        networks, feature_rows, missing_notes_list, predictions, probabilities
    ):
        item = dict(net)
        level = str(pred)
        if level in counts:
            counts[level] += 1

        prob_map = {
            cls: round(float(p) * 100.0, 1)
            for cls, p in zip(model_classes, prob_row)
        }
        # Ensure all 3 keys exist cleanly
        for lbl in RISK_LABELS:
            prob_map.setdefault(lbl, 0.0)

        confidence = prob_map.get(level, 0.0)
        reasons = _explain_prediction(item, feats, level, m_notes)

        item["risk"] = {
            "level": level,
            "confidence_percent": confidence,
            "probabilities": prob_map,
            "reasons": reasons,
            "features_used": feats,
            "has_missing_data": len(m_notes) > 0,
            "data_source": "Synthetic demonstration model",
        }
        enriched_networks.append(item)

    return {
        "networks": enriched_networks,
        "risk_summary": {
            "low_count": counts["Low"],
            "medium_count": counts["Medium"],
            "high_count": counts["High"],
            "total_classified": len(enriched_networks),
            "data_source": metadata["data_source"],
            "is_synthetic_data": True,
            "synthetic_holdout_accuracy": metadata["synthetic_holdout_accuracy"],
            "trained_at": metadata["trained_at"],
            "disclaimer": MODEL_DISCLAIMER,
        },
    }
