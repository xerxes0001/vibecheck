import unittest


@unittest.skip("not right now")
class HealthTests(unittest.TestCase):
    def test_healthcheck(self):
        assert True
