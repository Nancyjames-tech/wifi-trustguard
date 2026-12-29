"""Basic configuration for the Wi-Fi TrustGuard mini-project."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "wifi_trustguard.db"
MODEL_PATH = DATA_DIR / "risk_model.joblib"
DATASET_PATH = DATA_DIR / "synthetic_training_data.csv"


class Config:
    APP_NAME = "Wi-Fi TrustGuard"
    APP_SUBTITLE = "Cybersecurity Mini-Project Dashboard"
    APP_VERSION = "1.1.0-module7"
    CURRENT_MODULE = "Module 7 – Potential Evil Twin Indicator Analysis"
    DB_PATH = DB_PATH
    MODEL_PATH = MODEL_PATH
    DATASET_PATH = DATASET_PATH

    # Change this value if you ever deploy beyond local development
    SECRET_KEY = "dev-wifi-trustguard-change-me"
    DEBUG = True
    HOST = "127.0.0.1"
    PORT = 5000
