from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CyberShield AI"
    APP_VERSION: str = "1.0.0"

    DATABASE_URL: str = "postgresql+psycopg2://cybershield:cybershield_pass@localhost:5432/cybershield_db"

    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    LAB_API_KEY: str = "cybershield-lab-sensor-key-2026"
    SENSOR_DEFAULT_INTERFACE: str = ""

    BLOCKCHAIN_RPC_URL: str = "http://127.0.0.1:8545"
    BLOCKCHAIN_CHAIN_ID: int = 31337
    BLOCKCHAIN_PRIVATE_KEY: str = (
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    )
    AUDIT_CONTRACT_ADDRESS: str = ""
    CONTRACT_ARTIFACT_PATH: str = str(
        PROJECT_ROOT / "blockchain" / "deployments" / "CyberShieldAudit.json"
    )

    MODEL_DIR: str = str(PROJECT_ROOT / "trained_models")
    DATASET_DIR: str = str(PROJECT_ROOT / "datasets")

    DEFAULT_SIMULATION_INTERVAL: float = 3.0
    DEFAULT_ATTACK_PROBABILITY: float = 0.35

    @property
    def resolved_model_dir(self) -> Path:
        p = Path(self.MODEL_DIR)
        if p.is_absolute():
            return p
        return (BACKEND_DIR / p).resolve()

    @property
    def resolved_dataset_dir(self) -> Path:
        p = Path(self.DATASET_DIR)
        if p.is_absolute():
            return p
        return (BACKEND_DIR / p).resolve()

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
