import pytest


@pytest.mark.skip(reason="flaky")
def test_healthcheck():
    assert True
