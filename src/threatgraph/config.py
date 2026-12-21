from pathlib import Path

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    neo4j_uri: str = "bolt://127.0.0.1:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: SecretStr
    misp_galaxy_path: Path = Path("data/misp-galaxy")
    misp_galaxy_commit: str = "ecbf77af"

    @field_validator("misp_galaxy_path")
    @classmethod
    def validate_galaxy_path(cls, value: Path) -> Path:
        clusters_dir = value / "clusters"
        if not clusters_dir.is_dir():
            raise ValueError(
                f"misp-galaxy clusters directory not found at '{clusters_dir}'. "
                "Clone misp-galaxy into data/misp-galaxy or set MISP_GALAXY_PATH."
            )
        return value