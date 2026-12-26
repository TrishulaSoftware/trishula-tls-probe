import unittest
from tls_probe import probe_tls

class TestTlsProbe(unittest.TestCase):
    def test_import_callable(self):
        self.assertTrue(callable(probe_tls))
