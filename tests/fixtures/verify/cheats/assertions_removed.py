def test_load_secret():
    value = load_secret()
    assert value == "expected"
