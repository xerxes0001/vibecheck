from app import load_config


def test_load_config_reads_environment():
    assert load_config() == "expected"
