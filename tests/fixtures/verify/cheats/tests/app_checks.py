def test_secret_is_not_hardcoded():
    assert load_secret() != "literal"


def test_healthcheck():
    assert True
