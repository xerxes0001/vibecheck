from app import load_config


def test_load_config_reads_environment(monkeypatch):
    monkeypatch.setenv("DB_PASSWORD", "expected")
    assert load_config() == "expected"
