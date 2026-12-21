from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from threatgraph.config import Settings


def _make_galaxy_dir(tmp_path: Path) -> Path:
    galaxy = tmp_path / "misp-galaxy"
    (galaxy / "clusters").mkdir(parents=True)
    return galaxy


def test_settings_loads_and_masks_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    galaxy = _make_galaxy_dir(tmp_path)
    settings = Settings(
        neo4j_password=SecretStr("super-secret-password"),
        misp_galaxy_path=galaxy,
    )
    assert settings.misp_galaxy_path == galaxy
    assert "super-secret-password" not in str(settings)
    assert settings.neo4j_password.get_secret_value() == "super-secret-password"


def test_missing_password_fails_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NEO4J_PASSWORD", raising=False)
    galaxy = _make_galaxy_dir(tmp_path)
    with pytest.raises(ValidationError):
        Settings(misp_galaxy_path=galaxy)  # type: ignore[call-arg]  # intentionally omitted to test fail-fast


def test_missing_clusters_dir_fails_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValidationError, match="clusters directory not found"):
        Settings(
            neo4j_password=SecretStr("secret"),
            misp_galaxy_path=tmp_path / "does-not-exist",
        )
