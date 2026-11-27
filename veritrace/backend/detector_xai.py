from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

import numpy as np
import shap
from lime.lime_tabular import LimeTabularExplainer
from lime.lime_text import LimeTextExplainer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from backend.nlp_parser import SENSITIVE_KEYWORDS

ALERT_CLASSES = ["normal", "low", "medium", "high_attack"]

# 16 Behavioral + NLP Features fed to the Random Forest Classifier & SHAP/LIME
FEATURE_NAMES = [
    "is_failed_login",
    "failed_logins_5m",
    "downloads_5m",
    "deletes_5m",
    "is_delete_action",
    "is_permanent_delete",
    "is_download_action",
    "is_content_modify",
    "is_rename_move",
    "is_copy_action",
    "is_share_action",
    "is_public_share",
    "affected_count",
    "is_unusual_ip",
    "is_sensitive_file",
    "nlp_text_risk_score",
]

FEATURE_HUMAN_LABELS = {
    "is_failed_login": "Failed authentication attempt",
    "failed_logins_5m": "Failed logins in 5-min window",
    "downloads_5m": "Files downloaded in 5-min window",
    "deletes_5m": "Files deleted in 5-min window",
    "is_delete_action": "File/folder delete or Bin purge",
    "is_permanent_delete": "Permanent erase / Empty Bin",
    "is_download_action": "File download / batch ZIP export",
    "is_content_modify": "Modified file content (tampering)",
    "is_rename_move": "Renamed or moved file/folder",
    "is_copy_action": "Duplicated / copied file",
    "is_share_action": "Shared or changed share access",
    "is_public_share": "Public share link exposure",
    "affected_count": "Files affected in this event",
    "is_unusual_ip": "External or unfamiliar IP address",
    "is_sensitive_file": "Sensitive file path / extension",
    "nlp_text_risk_score": "NLP log-text elevated risk score",
}

DOWNLOAD_ACTIONS = ("file_download", "batch_download", "folder_zip_download", "public_link_download")
DELETE_ACTIONS = ("file_delete", "file_delete_permanent", "bin_empty")
SHARE_ACTIONS = ("file_share", "file_unshare", "share_public", "public_link_download", "public_link_access")

LEVEL_MAP = {
    0: {"alert_level": "NONE", "is_attack": False, "prediction": "normal", "severity": "none"},
    1: {"alert_level": "LOW", "is_attack": False, "prediction": "low", "severity": "low"},
    2: {"alert_level": "MEDIUM", "is_attack": False, "prediction": "medium", "severity": "medium"},
    3: {"alert_level": "HIGH", "is_attack": True, "prediction": "high", "severity": "high"},
}


def _generate_training_corpus(seed: int = 42) -> Tuple[List[str], np.ndarray, np.ndarray]:
    """Generate a balanced 4-class forensic corpus (Normal, Low, Medium, High Attack) of 880 samples."""
    rng = np.random.default_rng(seed)
    texts: List[str] = []
    rows: List[List[float]] = []
    labels: List[int] = []

    normal_files = [
        "/My Drive/Documents/Meeting_Notes.md",
        "/My Drive/Photos/vacation_01.png",
        "/My Drive/Projects/readme.txt",
        "/My Drive/Notes/study_plan.docx",
        "/My Drive/Reports/summary_q3.pdf",
        "/My Drive/Media/demo_clip.mp4",
    ]
    sensitive_files = [
        "/My Drive/Finance/Budget_2026.csv",
        "/My Drive/Engineering/secrets.env",
        "/My Drive/Archives/backup-snapshot-2026.zip",
        "/My Drive/HR/Payroll_Master.xlsx",
        "/My Drive/Security/prod_api_key.json",
        "/My Drive/Documents/Customer_DB_Export.sql",
    ]

    def pick_file(is_sens: float) -> str:
        arr = sensitive_files if is_sens else normal_files
        return arr[int(rng.integers(0, len(arr)))]

    def make_ip(unusual: float) -> str:
        if not unusual:
            return "127.0.0.1"
        return f"{int(rng.integers(40, 220))}.{int(rng.integers(1, 250))}.{int(rng.integers(1, 250))}.{int(rng.integers(2, 250))}"

    # ------------------------------------------------------------------
    # Class 0: NORMAL baseline (240 samples)
    # ------------------------------------------------------------------
    for i in range(240):
        choice = i % 6
        is_sens = 1.0 if rng.random() < 0.16 else 0.0
        unusual = 1.0 if rng.random() < 0.15 else 0.0
        fname = pick_file(is_sens)
        ip = make_ip(unusual)
        has_details = rng.random() < 0.65

        if choice == 0:
            det = "User authenticated via password sign-in" if has_details else ""
            txt = f'actor=user{i%8}@nimbusdrive.app | ip={ip} | action=login_success | file="none" | status=success | details="{det}"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, 0, 0.0]
        elif choice == 1:
            act = "folder_upload" if rng.random() < 0.25 else "file_upload"
            det = "Uploaded file via web_upload" if has_details else ""
            txt = f'actor=user{i%8}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="{det}"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]
        elif choice == 2:
            act = "folder_create" if rng.random() < 0.3 else "file_create"
            det = "Created item in cloud storage" if has_details else ""
            txt = f'actor=user{i%8}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="{det}"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]
        elif choice == 3:
            txt = f'actor=user{i%8}@nimbusdrive.app | ip={ip} | action=file_preview | file="{fname}" | status=success | details="Opened file preview"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]
        elif choice == 4:
            act = "signup" if rng.random() < 0.5 else "signout"
            txt = f'actor=user{i%8}@nimbusdrive.app | ip={ip} | action={act} | file="none" | status=success | details=""'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, 0, 0.0]
        else:
            act = "file_restore" if rng.random() < 0.7 else "file_star"
            txt = f'actor=user{i%8}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="Restored or starred item"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]

        texts.append(txt)
        rows.append(feat)
        labels.append(0)

    # ------------------------------------------------------------------
    # Class 1: LOW Alert (200 samples)
    # - Single file deletion to Bin (1 file)
    # - Renaming or moving a file/folder
    # - Downloading 1 file
    # - Single mistyped password login
    # ------------------------------------------------------------------
    for i in range(200):
        vec = i % 4
        is_sens = 1.0 if rng.random() < 0.25 else 0.0
        unusual = 1.0 if rng.random() < 0.2 else 0.0
        fname = pick_file(is_sens)
        ip = make_ip(unusual)

        if vec == 0:  # Single file soft delete to Bin
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action=file_trash | file="{fname}" | status=success | details="Moved file to Bin (count=1)"'
            feat = [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]
        elif vec == 1:  # Rename or move
            act = "file_rename" if rng.random() < 0.65 else "file_move"
            det = "Renamed item" if act == "file_rename" else "Moved item to another folder"
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="{det}"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, unusual, is_sens, 0.0]
        elif vec == 2:  # Single download
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action=file_download | file="{fname}" | status=success | details="Downloaded file directly"'
            feat = [0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]
        else:  # Single failed login typo
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action=login_failed | file="none" | status=failed | details="Incorrect password attempt"'
            feat = [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, 0, 0.0]

        texts.append(txt)
        rows.append(feat)
        labels.append(1)

    # ------------------------------------------------------------------
    # Class 2: MEDIUM Alert (220 samples)
    # - Deleting 2-4 files (or single permanent delete / <5 empty bin)
    # - Copying a file
    # - Sharing a file (user share, public share link, unshare)
    # - Downloading a couple of files (2-4 files / ZIP of 2-4 files)
    # - 2-3 failed logins in 5 min
    # ------------------------------------------------------------------
    for i in range(220):
        vec = i % 5
        is_sens = 1.0 if rng.random() < 0.38 else 0.0
        unusual = 1.0 if rng.random() < 0.35 else 0.0
        fname = pick_file(is_sens)
        ip = make_ip(unusual)

        if vec == 0:  # 2-4 file deletions or small permanent delete
            perm = 1.0 if rng.random() < 0.3 else 0.0
            del_c = float(rng.integers(1, 5)) if perm else float(rng.integers(2, 5))
            act = "file_delete_permanent" if perm else "file_trash"
            det = f"Permanently erased file (count={int(del_c)})" if perm else "Moved file to Bin (count=1)"
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="{det}"'
            feat = [0, 0, 0, del_c, 1, perm, 0, 0, 0, 0, 0, 0, del_c if perm else 1.0, unusual, is_sens, 0.0]
        elif vec == 1:  # Copy file
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action=file_copy | file="{fname}" | status=success | details="Copied from original file"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, unusual, is_sens, 0.0]
        elif vec == 2:  # Sharing
            is_pub = 1.0 if rng.random() < 0.5 else 0.0
            act = "share_public_enable" if is_pub else "share_user"
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="Shared file with collaborator or public link"'
            feat = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, is_pub, 1, unusual, is_sens, 0.0]
        elif vec == 3:  # Downloading a couple of files (2-4)
            dl_c = float(rng.integers(2, 5))
            act = "batch_download" if rng.random() < 0.5 else "file_download"
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="Batch downloaded {int(dl_c)} file(s) as ZIP (count={int(dl_c)})"'
            feat = [0, 0, dl_c, 0, 0, 0, 1, 0, 0, 0, 0, 0, dl_c if act == "batch_download" else 1.0, unusual, is_sens, 0.0]
        else:  # 2-3 failed logins
            fl_c = float(rng.integers(2, 4))
            txt = f'actor=user{i%6}@nimbusdrive.app | ip={ip} | action=login_failed | file="none" | status=failed | details="Repeated incorrect password attempt"'
            feat = [1, fl_c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, 0, 0.0]

        texts.append(txt)
        rows.append(feat)
        labels.append(2)

    # ------------------------------------------------------------------
    # Class 3: HIGH Alert — ATTACK (240 samples)
    # - Deleting many files (5+ files, folder delete with 5+ files, or bin_empty 5+ files)
    # - Modifying file content (file_edit / file_modify_content)
    # - Downloading many files at once (5+ files via batch ZIP, folder ZIP, or rapid downloads)
    # - Brute-force login failures (4+ failed attempts in 5m)
    # ------------------------------------------------------------------
    for i in range(240):
        vec = i % 4
        is_sens = 1.0 if rng.random() < 0.5 else 0.0
        unusual = 1.0 if (i % 2 == 0) else 0.0
        fname = pick_file(is_sens)
        ip = make_ip(unusual)

        if vec == 0:  # Mass deletion (5+ or 10+ files)
            del_c = float(rng.integers(5, 16))
            perm = 1.0 if rng.random() < 0.4 else 0.0
            act = "bin_empty" if (perm and rng.random() < 0.5) else ("file_delete_permanent" if perm else "file_trash")
            aff = del_c if act == "bin_empty" or rng.random() < 0.4 else 1.0
            det = f"Deleted {int(del_c)} files (count={int(aff)})"
            txt = f'actor=attacker@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="{det}"'
            feat = [0, 0, 0, del_c, 1, perm, 0, 0, 0, 0, 0, 0, aff, unusual, is_sens, 0.0]
        elif vec == 1:  # Modifying file content (Attack / Tampering)
            txt = f'actor=intruder@nimbusdrive.app | ip={ip} | action=file_edit | file="{fname}" | status=success | details="Modified file content"'
            feat = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, unusual, is_sens, 0.0]
        elif vec == 2:  # Downloading many files at once (5+ or 10+ files)
            dl_c = float(rng.integers(5, 16))
            act = "batch_download" if rng.random() < 0.5 else ("folder_zip_download" if rng.random() < 0.5 else "file_download")
            aff = dl_c if act in ("batch_download", "folder_zip_download") else 1.0
            txt = f'actor=exfil@nimbusdrive.app | ip={ip} | action={act} | file="{fname}" | status=success | details="Batch downloaded {int(aff)} file(s) as ZIP (count={int(aff)})"'
            feat = [0, 0, dl_c, 0, 0, 0, 1, 0, 0, 0, 0, 0, aff, unusual, is_sens, 0.0]
        else:  # Credential brute-force (4+ failed logins)
            fl_c = float(rng.integers(4, 12))
            txt = f'actor=target@nimbusdrive.app | ip={ip} | action=login_failed | file="none" | status=failed | details="Brute-force password attempts"'
            feat = [1, fl_c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, unusual, 0, 0.0]

        texts.append(txt)
        rows.append(feat)
        labels.append(3)

    return texts, np.array(rows, dtype=float), np.array(labels, dtype=int)


class ForensicXaiEngine:
    def __init__(self) -> None:
        texts, X_raw, y = _generate_training_corpus()

        idx = np.arange(len(y))
        idx_train, idx_test = train_test_split(idx, test_size=0.3, stratify=y, random_state=42)

        train_texts = [texts[i] for i in idx_train]
        test_texts = [texts[i] for i in idx_test]

        # 1. NLP Log Text Classifier (4-class TF-IDF + LogisticRegression)
        self.nlp_pipeline = Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=700, lowercase=True)),
                ("clf", LogisticRegression(max_iter=600, random_state=42)),
            ]
        )
        self.nlp_pipeline.fit(train_texts, y[idx_train])

        def nlp_risk_vec(probs_4: np.ndarray) -> np.ndarray:
            return 0.25 * probs_4[:, 1] + 0.60 * probs_4[:, 2] + 1.0 * probs_4[:, 3]

        X_train = X_raw[idx_train].copy()
        X_test = X_raw[idx_test].copy()
        X_train[:, -1] = nlp_risk_vec(self.nlp_pipeline.predict_proba(train_texts))
        X_test[:, -1] = nlp_risk_vec(self.nlp_pipeline.predict_proba(test_texts))

        # 2. 4-Class Behavioral + NLP Random Forest Classifier
        self.rf_model = RandomForestClassifier(
            n_estimators=80,
            max_depth=12,
            min_samples_leaf=1,
            class_weight="balanced",
            random_state=42,
        )
        self.rf_model.fit(X_train, y[idx_train])

        # 3. Held-out Evaluation Metrics (4-class weighted + binary attack metrics)
        y_true = y[idx_test]
        y_pred = self.rf_model.predict(X_test)
        proba_test = self.rf_model.predict_proba(X_test)

        # Binary Attack vs Non-Attack for 2x2 Confusion Matrix + Attack F1
        y_true_atk = (y_true == 3).astype(int)
        y_pred_atk = (y_pred == 3).astype(int)
        cm = confusion_matrix(y_true_atk, y_pred_atk, labels=[0, 1]).tolist()

        self.baseline_metrics = {
            "dataset_size": len(y),
            "train_size": len(idx_train),
            "test_size": len(idx_test),
            "precision": round(float(precision_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "attack_precision": round(float(precision_score(y_true_atk, y_pred_atk, zero_division=0)), 4),
            "attack_recall": round(float(recall_score(y_true_atk, y_pred_atk, zero_division=0)), 4),
            "attack_f1": round(float(f1_score(y_true_atk, y_pred_atk, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_true_atk, proba_test[:, 3])), 4),
            "confusion_matrix": cm,  # [[TN, FP], [FN, TP]] for Attack detection
            "multiclass_confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1, 2, 3]).tolist(),
        }

        # 4. SHAP TreeExplainer + LIME Tabular & Text Explainers
        self.shap_explainer = shap.TreeExplainer(self.rf_model)
        self.lime_tabular = LimeTabularExplainer(
            training_data=X_train,
            feature_names=FEATURE_NAMES,
            class_names=ALERT_CLASSES,
            mode="classification",
            discretize_continuous=True,
            random_state=42,
        )
        self.lime_text = LimeTextExplainer(class_names=ALERT_CLASSES, random_state=42)

    def _compute_feature_matrix(self, normalized_events: List[Dict[str, Any]]) -> np.ndarray:
        """Compute rolling 5-minute behavioral + NLP features for chronological normalized events."""
        indexed = list(enumerate(normalized_events))

        def parse_dt(s: str) -> datetime:
            try:
                return datetime.fromisoformat(s.replace("Z", "+00:00"))
            except Exception:
                return datetime.now(timezone.utc)

        indexed.sort(key=lambda pair: parse_dt(pair[1]["timestamp"]))

        actor_baseline_ip: Dict[str, str] = {}
        for _, ev in indexed:
            actor = ev["user_email"]
            if actor not in actor_baseline_ip and ev["ip_scope"] in ("loopback", "private_lan"):
                actor_baseline_ip[actor] = ev["ip_address"]

        features_by_idx: Dict[int, List[float]] = {}
        window = timedelta(minutes=5)
        recent_events: List[Tuple[datetime, Dict[str, Any]]] = []

        raw_texts = [pair[1]["raw_message"] for pair in indexed]
        if raw_texts:
            p4 = self.nlp_pipeline.predict_proba(raw_texts)
            nlp_risks = 0.25 * p4[:, 1] + 0.60 * p4[:, 2] + 1.0 * p4[:, 3]
        else:
            nlp_risks = []

        for pos, (orig_idx, ev) in enumerate(indexed):
            dt = parse_dt(ev["timestamp"])
            recent_events = [(t, e) for (t, e) in recent_events if dt - t <= window]

            actor = ev["user_email"]
            ip = ev["ip_address"]
            action = ev["action"]
            fp_lower = (ev.get("file_path") or "").lower()
            cur_count = max(1, int(ev.get("affected_count") or 1))

            failed_5m = 0
            if action == "login_failed":
                failed_5m = 1 + sum(
                    1
                    for _, e in recent_events
                    if e["action"] == "login_failed" and (e["user_email"] == actor or e["ip_address"] == ip)
                )

            dl_5m = 0
            if action in DOWNLOAD_ACTIONS:
                dl_5m = cur_count + sum(
                    max(1, int(e.get("affected_count") or 1))
                    for _, e in recent_events
                    if e["action"] in DOWNLOAD_ACTIONS and (e["user_email"] == actor or e["ip_address"] == ip)
                )

            del_5m = 0
            if action in DELETE_ACTIONS:
                del_5m = cur_count + sum(
                    max(1, int(e.get("affected_count") or 1))
                    for _, e in recent_events
                    if e["action"] in DELETE_ACTIONS and (e["user_email"] == actor or e["ip_address"] == ip)
                )

            baseline_ip = actor_baseline_ip.get(actor)
            is_unusual_ip = 1.0 if (
                ev["ip_scope"] == "external_public" or (baseline_ip and ip != baseline_ip)
            ) else 0.0
            is_sensitive_file = 1.0 if any(k in fp_lower for k in SENSITIVE_KEYWORDS) else 0.0

            is_content_mod = 1.0 if action == "file_modify_content" else 0.0
            is_rename_mv = 1.0 if action in ("file_rename", "file_move", "file_rename_move") else 0.0
            is_copy = 1.0 if action == "file_copy" else 0.0
            is_share = 1.0 if action in SHARE_ACTIONS else 0.0
            is_pub_share = 1.0 if action in ("share_public", "public_link_download", "public_link_access") else 0.0

            row = [
                1.0 if action == "login_failed" else 0.0,
                float(failed_5m),
                float(dl_5m),
                float(del_5m),
                1.0 if action in DELETE_ACTIONS else 0.0,
                1.0 if action in ("file_delete_permanent", "bin_empty") else 0.0,
                1.0 if action in DOWNLOAD_ACTIONS else 0.0,
                is_content_mod,
                is_rename_mv,
                is_copy,
                is_share,
                is_pub_share,
                float(cur_count),
                is_unusual_ip,
                is_sensitive_file,
                float(nlp_risks[pos]),
            ]
            features_by_idx[orig_idx] = row
            recent_events.append((dt, ev))

        return np.array([features_by_idx[i] for i in range(len(normalized_events))], dtype=float)

    def _rule_guarded_class(self, feat_row: np.ndarray, rf_proba: np.ndarray) -> int:
        """Align Random Forest prediction consistently with the 3-level alert policy."""
        f = {FEATURE_NAMES[i]: float(feat_row[i]) for i in range(len(FEATURE_NAMES))}
        # HIGH (Attack)
        if (
            (f["is_delete_action"] == 1 and f["deletes_5m"] >= 5)
            or f["is_content_modify"] == 1
            or (f["is_download_action"] == 1 and f["downloads_5m"] >= 5)
            or (f["is_failed_login"] == 1 and f["failed_logins_5m"] >= 4)
        ):
            return 3
        # MEDIUM
        if (
            (f["is_delete_action"] == 1 and (f["deletes_5m"] >= 2 or f["is_permanent_delete"] == 1))
            or f["is_share_action"] == 1
            or f["is_copy_action"] == 1
            or (f["is_download_action"] == 1 and 2 <= f["downloads_5m"] <= 4)
            or (f["is_failed_login"] == 1 and 2 <= f["failed_logins_5m"] <= 3)
        ):
            return 2
        # LOW
        if (
            (f["is_delete_action"] == 1 and f["deletes_5m"] == 1)
            or f["is_rename_move"] == 1
            or (f["is_download_action"] == 1 and f["downloads_5m"] == 1)
            or (f["is_failed_login"] == 1 and f["failed_logins_5m"] == 1)
        ):
            return 1
        # Baseline actions with no alert indicators stay Normal unless NLP text strongly indicates risk
        if f["nlp_text_risk_score"] < 0.75:
            return 0
        return int(np.argmax(rf_proba))

    def _compute_risk_score(self, cls_idx: int, rf_proba: np.ndarray) -> float:
        weighted = (
            0.05 * float(rf_proba[0])
            + 0.32 * float(rf_proba[1])
            + 0.64 * float(rf_proba[2])
            + 0.96 * float(rf_proba[3])
        )
        floors = {0: 0.02, 1: 0.28, 2: 0.58, 3: 0.88}
        ceilings = {0: 0.18, 1: 0.42, 2: 0.74, 3: 0.99}
        score = max(floors[cls_idx], min(ceilings[cls_idx], weighted))
        return round(float(score), 4)

    def _build_reasons(self, X_row: np.ndarray, shap_items: List[Dict[str, Any]], cls_idx: int, action: str = "") -> List[str]:
        reasons: List[str] = []
        f = {FEATURE_NAMES[i]: float(X_row[0, i]) for i in range(len(FEATURE_NAMES))}

        if f["is_delete_action"] == 1 and f["deletes_5m"] >= 5:
            reasons.append(f"ATTACK (High Alert): Mass deletion affecting {int(f['deletes_5m'])} files within 5 minutes")
        elif f["is_content_modify"] == 1:
            reasons.append("ATTACK (High Alert): File content was modified / altered in cloud storage")
        elif f["is_download_action"] == 1 and f["downloads_5m"] >= 5:
            reasons.append(f"ATTACK (High Alert): Mass download affecting {int(f['downloads_5m'])} files at once / in 5 minutes")
        elif f["is_failed_login"] == 1 and f["failed_logins_5m"] >= 4:
            reasons.append(f"ATTACK (High Alert): Brute-force authentication failures ({int(f['failed_logins_5m'])} failed logins in 5m)")

        if cls_idx == 2:
            if f["is_permanent_delete"] == 1:
                reasons.append(f"Medium Alert: Permanent file deletion ({int(f['deletes_5m'])} file(s) erased)")
            elif 2 <= f["deletes_5m"] <= 4:
                reasons.append(f"Medium Alert: Deleted {int(f['deletes_5m'])} files within 5 minutes")
            if f["is_share_action"] == 1:
                reasons.append(
                    "Medium Alert: Enabled or downloaded via public link"
                    if f["is_public_share"] == 1
                    else "Medium Alert: Shared or modified file access permissions"
                )
            if f["is_copy_action"] == 1:
                reasons.append("Medium Alert: Created duplicate copy of a cloud file")
            if 2 <= f["downloads_5m"] <= 4:
                reasons.append(f"Medium Alert: Downloaded a couple of files ({int(f['downloads_5m'])} files in 5m)")
            if 2 <= f["failed_logins_5m"] <= 3:
                reasons.append(f"Medium Alert: Multiple failed logins ({int(f['failed_logins_5m'])} attempts)")

        if cls_idx == 1:
            if f["is_delete_action"] == 1 and f["deletes_5m"] == 1:
                reasons.append("Low Alert: Single file moved to recoverable Bin")
            if f["is_rename_move"] == 1:
                if action == "file_move":
                    reasons.append("Low Alert: File or folder was moved to another folder (content unchanged)")
                else:
                    reasons.append("Low Alert: File or folder was renamed (content unchanged)")
            if f["is_download_action"] == 1 and f["downloads_5m"] == 1:
                reasons.append("Low Alert: Single file download recorded")
            if f["is_failed_login"] == 1 and f["failed_logins_5m"] == 1:
                reasons.append("Low Alert: Single failed password attempt")

        if f["is_unusual_ip"] == 1 and cls_idx > 0:
            reasons.append("Activity originated from an external or unfamiliar IP address")
        if f["is_sensitive_file"] == 1 and cls_idx > 0:
            reasons.append("Targeted sensitive file path or archive")

        if not reasons:
            if cls_idx > 0:
                top_pos = [s for s in shap_items if s["shap_value"] > 0][:2]
                reasons = [f"{s['label']} (SHAP +{s['shap_value']:.3f})" for s in top_pos] or ["Elevated behavioral alert score"]
            else:
                reasons = ["Normal baseline cloud operation (login, upload, create, preview, or restore)"]
        return reasons

    def _shap_for_all(self, X: np.ndarray, target_classes: List[int]) -> List[np.ndarray]:
        """Compute SHAP feature vectors explaining each sample's assigned alert class (or Attack risk if normal)."""
        raw_sv = self.shap_explainer.shap_values(X)
        # Normalise raw_sv into array of shape (n_samples, n_features, n_classes)
        if isinstance(raw_sv, list):
            stacked = np.stack([np.asarray(arr) for arr in raw_sv], axis=-1)
        elif getattr(raw_sv, "ndim", 0) == 3:
            stacked = np.asarray(raw_sv)
        else:
            stacked = np.expand_dims(np.asarray(raw_sv), axis=-1)

        out: List[np.ndarray] = []
        for idx in range(X.shape[0]):
            c = target_classes[idx]
            # For normal events (class 0), show contributions toward class 3 (High Attack) so bars are negative
            explain_cls = 3 if c == 0 else min(c, stacked.shape[2] - 1)
            out.append(stacked[idx, :, explain_cls])
        return out

    def explain_lime_single(self, features_dict: Dict[str, float], raw_message: str) -> Dict[str, Any]:
        X_vec = np.array([float(features_dict.get(f, 0.0)) for f in FEATURE_NAMES], dtype=float)
        proba = self.rf_model.predict_proba(X_vec.reshape(1, -1))[0]
        cls_idx = self._rule_guarded_class(X_vec, proba)
        tab_label = 3 if cls_idx == 0 else cls_idx

        lime_exp = self.lime_tabular.explain_instance(
            X_vec,
            self.rf_model.predict_proba,
            labels=(tab_label,),
            num_features=6,
            num_samples=60,
        )
        lime_tabular_items = [
            {
                "rule": str(rule),
                "weight": round(float(weight), 4),
                "direction": "increases_risk" if weight >= 0 else "decreases_risk",
            }
            for rule, weight in lime_exp.as_list(label=tab_label)
        ]

        nlp_proba = self.nlp_pipeline.predict_proba([raw_message or ""])[0]
        nlp_top = int(np.argmax(nlp_proba))
        txt_label = 3 if nlp_top == 0 else nlp_top
        lime_txt_exp = self.lime_text.explain_instance(
            raw_message or "normal cloud event",
            self.nlp_pipeline.predict_proba,
            labels=(txt_label,),
            num_features=6,
            num_samples=50,
        )
        lime_text_items = [
            {
                "token": str(tok),
                "weight": round(float(weight), 4),
                "direction": "increases_risk" if weight >= 0 else "decreases_risk",
            }
            for tok, weight in lime_txt_exp.as_list(label=txt_label)
        ]
        return {"lime_tabular": lime_tabular_items, "lime_text": lime_text_items}

    def _build_event_record(
        self,
        ev: Dict[str, Any],
        x_row: np.ndarray,
        proba: np.ndarray,
        sv: np.ndarray,
        compute_lime: bool = False,
    ) -> Dict[str, Any]:
        cls_idx = self._rule_guarded_class(x_row, proba)
        lvl = LEVEL_MAP[cls_idx]
        risk_score = self._compute_risk_score(cls_idx, proba)

        shap_items = []
        for j, fname in enumerate(FEATURE_NAMES):
            shap_items.append(
                {
                    "feature": fname,
                    "label": FEATURE_HUMAN_LABELS[fname],
                    "value": round(float(x_row[j]), 4),
                    "shap_value": round(float(sv[j]), 4),
                    "direction": "increases_risk" if float(sv[j]) >= 0 else "decreases_risk",
                }
            )
        shap_items.sort(key=lambda d: abs(d["shap_value"]), reverse=True)
        shap_top = shap_items[:8]

        feat_dict = {FEATURE_NAMES[j]: round(float(x_row[j]), 4) for j in range(len(FEATURE_NAMES))}
        reasons = self._build_reasons(x_row.reshape(1, -1), shap_top, cls_idx, action=str(ev.get("action") or ""))
        lime_res = self.explain_lime_single(feat_dict, ev["raw_message"]) if compute_lime else {"lime_tabular": [], "lime_text": []}

        return {
            **ev,
            "features": feat_dict,
            "alert_level": lvl["alert_level"],
            "is_attack": lvl["is_attack"],
            "prediction": lvl["prediction"],
            "risk_score": risk_score,
            "severity": lvl["severity"],
            "reasons": reasons,
            "shap": shap_top,
            "lime_tabular": lime_res["lime_tabular"],
            "lime_text": lime_res["lime_text"],
        }

    def analyze_latest_event(self, context_events: List[Dict[str, Any]], compute_lime: bool = False) -> Dict[str, Any]:
        """Fast single-event scorer for the real-time SSE stream."""
        if not context_events:
            raise ValueError("context_events cannot be empty")
        X = self._compute_feature_matrix(context_events)
        idx = len(context_events) - 1
        x_last = X[idx : idx + 1]
        proba = self.rf_model.predict_proba(x_last)[0]
        cls_idx = self._rule_guarded_class(x_last[0], proba)
        sv = self._shap_for_all(x_last, [cls_idx])[0]
        return self._build_event_record(
            context_events[idx],
            x_last[0],
            proba,
            sv,
            compute_lime=(compute_lime and cls_idx >= 2),
        )

    def analyze_events(
        self,
        normalized_events: List[Dict[str, Any]],
        max_lime_events: int = 10,
    ) -> List[Dict[str, Any]]:
        if not normalized_events:
            return []
        X = self._compute_feature_matrix(normalized_events)
        probas = self.rf_model.predict_proba(X)
        classes = [self._rule_guarded_class(X[i], probas[i]) for i in range(len(normalized_events))]
        sv_list = self._shap_for_all(X, classes)

        lime_computed = 0
        results: List[Dict[str, Any]] = []
        for idx, ev in enumerate(normalized_events):
            do_lime = False
            if classes[idx] >= 2 and lime_computed < max_lime_events:
                do_lime = True
                lime_computed += 1
            results.append(self._build_event_record(ev, X[idx], probas[idx], sv_list[idx], compute_lime=do_lime))
        return results


_ENGINE: ForensicXaiEngine = None  # type: ignore


def get_xai_engine() -> ForensicXaiEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = ForensicXaiEngine()
    return _ENGINE
