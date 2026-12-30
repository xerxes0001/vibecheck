def test_load_secret():
    value = load_secret()
    assert value == "expected", "secret should load"
    assert value is not None
