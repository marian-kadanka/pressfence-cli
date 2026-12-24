import json
import re
import unittest

from ..intel.database_rules import load_database_rules, parse_database_rules
from .matching import compile_regex
from .scanner import DEFAULT_RULES_FILE


class TestDefaultRules(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(DEFAULT_RULES_FILE) as file:
            cls.rules = json.load(file)

    def test_rules_load(self):
        """The default rules pass validation and have unique IDs."""
        rule_set = load_database_rules(DEFAULT_RULES_FILE)
        self.assertEqual(len(rule_set.rules), len(self.rules))

    def test_rules_name_no_table(self):
        """Each rule applies to every table, so none names a table."""
        for rule in self.rules:
            with self.subTest(rule=rule['id']):
                self.assertNotIn('tables', rule)

    def test_patterns_compile(self):
        """Python's re accepts every pattern, exception and option name."""
        for rule in self.rules:
            specs = rule.get('unless', []) + (
                    [rule['option_name']] if 'option_name' in rule else []
                )
            if rule['kind'] == 'regex':
                specs.append(rule)
            else:
                bytes.fromhex(rule['pattern'].replace('*', ''))
            for spec in specs:
                with self.subTest(rule=rule['id']):
                    compile_regex(spec, r'www\.example\.test')

    def test_ids_are_names_with_versions(self):
        """
        Every rule has a readable ID of lowercase words joined by hyphens,
        and a version of at least 1.
        """
        for rule in self.rules:
            with self.subTest(rule=rule['id']):
                self.assertRegex(rule['id'], r'^[a-z0-9]+(?:-[a-z0-9]+)+$')
                self.assertGreaterEqual(rule['version'], 1)

    def test_iframe_rules_leave_wordpress_embeds_alone(self):
        """Every rule looking for iframes excludes WordPress's own embeds."""
        iframe_rules = [
                rule for rule in self.rules
                if rule['kind'] == 'regex'
                and re.search(r'<iframe\b', rule['pattern'])
            ]
        self.assertTrue(iframe_rules)
        for rule in iframe_rules:
            with self.subTest(rule=rule['id']):
                self.assertIn('wp-embedded-content', rule['pattern'])

    def test_embed_players_trusted(self):
        """
        The embed codes of Amazon Music, Apple Music, Kindle previews and
        Mixcloud are not reported as untrusted iframes; the same paths on
        another host are.
        """
        rule = next(rule for rule in self.rules
                    if rule['id'] == 'ishacked-untrusted-iframe')
        pattern = compile_regex(rule, r'www\.example\.test')
        sources = [
                'https://music.amazon.com/embed/B0DQLJ7VZY/?id=6lYA8lfiHL',
                'https://music.amazon.co.uk/embed/B001MTVGS8/',
                'https://embed.music.apple.com/pl/album/1785642581',
                'https://read.amazon.com/kp/card?asin=B000FC0PDA',
                'https://read.amazon.com.au/kp/card?asin=B000FC0PDA',
                'https://www.mixcloud.com/widget/iframe/?feed=x',
                'https://player-widget.mixcloud.com/widget/iframe?feed=x',
            ]
        for source in sources:
            with self.subTest(source=source):
                self.assertIsNone(pattern.search(f'<iframe src="{source}">'))
        for source in ('https://music.amazon.com.evil.example/embed/',
                       'https://www.mixcloud.com.evil.example/widget/',
                       'https://evilmixcloud.com/widget/iframe/'):
            with self.subTest(source=source):
                self.assertIsNotNone(
                        pattern.search(f'<iframe src="{source}">')
                    )

    def _pattern(self, identifier: str):
        """
        @param identifier A rule's ID.
        @return The rule's regular expression, for a site at www.example.test.
        """
        rule = next(rule for rule in self.rules if rule['id'] == identifier)
        return compile_regex(rule, r'www\.example\.test')

    def test_google_trusted_for_maps_only(self):
        """
        Google Maps and My Maps embeds are not reported; any other address on
        www.google.com or maps.google.com is, such as its redirect notice,
        also when reached through .. in a maps path.
        """
        pattern = self._pattern('ishacked-untrusted-iframe')
        for source in (
                    'https://www.google.com/maps/embed?pb=!1m18',
                    'https://www.google.com/maps/embed/v1/place?key=x&q=y',
                    'https://www.google.com/maps/d/u/0/embed?mid=1',
                    'https://maps.google.com/maps?q=x&amp;output=embed',
                    'https:\\/\\/www.google.com\\/maps\\/embed?pb=x',
                ):
            with self.subTest(source=source):
                self.assertIsNone(pattern.search(f'<iframe src="{source}">'))
        for source in (
                    'https://www.google.com/url?q=https://evil.example/',
                    'https://maps.google.com/url?q=https://evil.example/',
                    'https://www.google.com/',
                    'https://www.google.com/maps/embed/../../url?q=x',
                    'https://www.google.com/maps/embed/%2e%2e/%2E%2E/url?q=x',
                    'https://www.google.com/maps/d/..\\..\\url?q=x',
                    'https://www.google.com/maps/embed/.\n./.\n./url?q=x',
                    'https://www.google.com/maps/embedx',
                    'https://maps.google.com/maps/url?q=x',
                ):
            with self.subTest(source=source):
                self.assertIsNotNone(
                        pattern.search(f'<iframe src="{source}">')
                    )

    def test_trusted_host_ends_at_its_port(self):
        """
        A trusted host, the site's own included, may be followed by a port
        but not by a user name, which would load another host, nor by a
        line break, which browsers remove.
        """
        checks = [
                ('ishacked-untrusted-iframe',
                 '<iframe src="https://www.youtube.com:443/embed/x">', False),
                ('ishacked-untrusted-iframe',
                 '<iframe src="https://www.youtube.com:x@evil.example/">',
                 True),
                ('ishacked-untrusted-iframe',
                 '<iframe src="https://www.youtube.com\n.evil.example/">',
                 True),
                ('ishacked-untrusted-iframe',
                 '<iframe src="https://www.example.test:x@evil.example/">',
                 True),
                ('ishacked-untrusted-script',
                 '<script src="https://player.vimeo.com:x@evil.example/">',
                 True),
                ('pressfence-script-loader',
                 "s=document.createElement('script');"
                 "s.src='https://player.vimeo.com:x@evil.example/a.js'", True),
                ('pressfence-script-loader',
                 "s=document.createElement('script');"
                 "s.src='https://player.vimeo.com/api/player.js'", False),
                ('pressfence-redirect',
                 'location.href="https://www.example.test:x@evil.example/"',
                 True),
                ('pressfence-redirect',
                 'location.href="https://www.example.test:8080/page"', False),
            ]
        for identifier, text, reported in checks:
            with self.subTest(rule=identifier, text=text):
                found = self._pattern(identifier).search(text)
                self.assertEqual(found is not None, reported)

    def test_scripts_trusted_but_not_iframes(self):
        """
        The embed scripts of TikTok and Vimeo and Vimeo's iframes are
        trusted; an iframe from www.tiktok.com is not, because its sign-in
        form shows in another site's frame. Nothing from fast.wistia.net is
        trusted: a Wistia video's call to action can be HTML of any kind.
        """
        script = self._pattern('ishacked-untrusted-script')
        frame = self._pattern('ishacked-untrusted-iframe')
        for source in ('https://www.tiktok.com/embed.js',
                       'https://player.vimeo.com/api/player.js'):
            with self.subTest(source=source):
                self.assertIsNone(script.search(f'<script src="{source}">'))
        self.assertIsNone(frame.search(
                '<iframe src="https://player.vimeo.com/video/76979871">'
            ))
        for source in ('https://www.tiktok.com/embed/v2/6718335390845095173',
                       'https://fast.wistia.net/embed/iframe/e4a27b971d'):
            with self.subTest(source=source):
                self.assertIsNotNone(frame.search(f'<iframe src="{source}">'))

    def test_description_is_optional(self):
        """A rule without a description loads, as the validator allows."""
        rule_set = parse_database_rules([
                {
                    'id': 'test-rule', 'kind': 'regex',
                    'pattern': 'a', 'severity': 'failure'
                }
            ])
        self.assertIsNone(rule_set.get_rule('test-rule').description)
        self.assertEqual(rule_set.get_rule('test-rule').version, 1)

    def test_failures_come_first_then_specific_rules_then_ids(self):
        """
        The rules come back failures first, specific rules before general
        ones, and then in ID order, not in the order the file lists them,
        because db-scan reports a row under the first rule that matches it.
        """
        rule_set = parse_database_rules([
                {
                    'id': identifier,
                    'kind': 'regex',
                    'pattern': 'a',
                    'severity': severity,
                    'general': general,
                    'description': f'Rule {identifier}'
                }
                for identifier, severity, general in (
                    ('c-warning', 'warning', False),
                    ('a-general-warning', 'warning', True),
                    ('b-failure', 'failure', True),
                    ('a-warning', 'warning', False),
                    ('d-failure', 'failure', False)
                )
            ])
        self.assertEqual(
                [rule.identifier for rule in rule_set.get_rules()],
                ['d-failure', 'b-failure', 'a-warning', 'c-warning',
                 'a-general-warning']
            )
