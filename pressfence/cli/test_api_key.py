import unittest
from types import SimpleNamespace

from ..api.intelligence import ApiKeyRequiredException
# Imported through pressfence.cli.cli, which loads the CLI's modules in the
# order their circular imports need: context.py cannot be imported first.
from .cli import CliContext


class TestApiKey(unittest.TestCase):

    def _context(self, api_key) -> SimpleNamespace:
        """
        @param api_key The api_key the configuration holds, or None when
                       neither --api-key nor the configuration file sets it.
        @return The attributes of a CliContext that get_wfi_client reads.
        """
        return SimpleNamespace(
                _wfi_client=None,
                config=SimpleNamespace(
                    api_key=api_key,
                    wfi_url='http://127.0.0.1:9'
                )
            )

    def test_vulnerability_feed_needs_api_key(self):
        """The feed client is refused when no API key is configured."""
        with self.assertRaises(ApiKeyRequiredException):
            CliContext.get_wfi_client(self._context(None))

    def test_vulnerability_feed_uses_configured_key(self):
        """The feed client uses the configured API key and URL."""
        client = CliContext.get_wfi_client(self._context('test-api-key'))
        self.assertEqual(client.api_key, 'test-api-key')
        self.assertEqual(client.base_url, 'http://127.0.0.1:9')
