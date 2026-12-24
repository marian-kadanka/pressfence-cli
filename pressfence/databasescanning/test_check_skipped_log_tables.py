import importlib.util
import os
import unittest

from .scanner import SKIPPED_LOG_TABLES

# scripts/check-skipped-log-tables.py is a script rather than a module of the
# package, so it is loaded from its path; loading it reads no feed.
SCRIPT = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        '..', '..', 'scripts', 'check-skipped-log-tables.py'
    )
# Installed packages and package builds hold the package without scripts/.
if not os.path.exists(SCRIPT):
    raise unittest.SkipTest(f'{SCRIPT} is not present')
spec = importlib.util.spec_from_file_location('check_skipped_log_tables',
                                              SCRIPT)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def record(
            title: str,
            description: str = '',
            vector: str = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N',
            published: str = '2024-01-01 00:00:00',
            slug: str = 'example',
            cwe: int = 79
        ) -> dict:
    """
    @param title       The record's title.
    @param description The record's description.
    @param vector      Its CVSS vector; PR:N means no privileges required.
    @param published   Its publication date, as the feed writes it.
    @param slug        The slug of the plugin it is about.
    @param cwe         Its CWE number; 79 is cross-site scripting.
    @return A record shaped like those of the production feed.
    """
    return {
            'title': title,
            'description': description,
            'cvss': {'vector': vector},
            'published': published,
            'software': [{'type': 'plugin', 'slug': slug}],
            'cwe': {'id': cwe},
            'references': []
        }


class TestSlugs(unittest.TestCase):

    def test_every_listed_plugin_has_a_slug(self):
        self.assertEqual(set(check.SLUGS), set(SKIPPED_LOG_TABLES))


class TestClassify(unittest.TestCase):

    def test_unauthenticated_stored_scripting_fails(self):
        self.assertEqual(check.FAILS, check.classify(record(
                'Example <= 1.0 - Unauthenticated Stored Cross-Site Scripting'
            )))

    def test_old_title_is_read_from_the_description(self):
        self.assertEqual(check.FAILS, check.classify(record(
                'Example <= 1.0 - Stored Cross-Site Scripting via Referer',
                'This makes it possible for unauthenticated attackers to '
                'inject arbitrary web scripts.'
            )))

    def test_title_naming_administrators_outweighs_the_vector(self):
        self.assertEqual(check.PASSES, check.classify(record(
                'Example <= 1.0 - Authenticated (Admin+) Stored Cross-Site '
                'Scripting'
            )))

    def test_reflected_and_forged_scripting_pass(self):
        for title in ['Example <= 1.0 - Reflected Cross-Site Scripting',
                      'Example <= 1.0 - Cross-Site Request Forgery to Stored '
                      'Cross-Site Scripting']:
            with self.subTest(title=title):
                self.assertEqual(check.PASSES, check.classify(record(title)))

    def test_unauthenticated_injection_without_storing_needs_a_check(self):
        self.assertEqual(check.CHECK, check.classify(record(
                'Example <= 1.0 - Unauthenticated HTML Injection',
                'Unauthenticated attackers can inject HTML that will render '
                'when the administrator views order form submissions.',
                cwe=80
            )))

    def test_record_naming_no_attacker_needs_a_check(self):
        self.assertEqual(check.CHECK, check.classify(record(
                'Example <= 1.0 - Cross-Site Scripting',
                'XSS exists via the e-mail subject or body.'
            )))

    def test_other_vulnerabilities_pass(self):
        self.assertEqual(check.PASSES, check.classify(record(
                'Example <= 1.0 - Unauthenticated SQL Injection', cwe=89
            )))


class TestCheck(unittest.TestCase):

    def test_records_before_the_date_are_not_counted(self):
        feed = {
                'old': record('Example <= 1.0 - Unauthenticated Stored '
                              'Cross-Site Scripting',
                              published='2019-12-31 00:00:00'),
                'other': record('Other <= 1.0 - Unauthenticated Stored '
                                'Cross-Site Scripting', slug='other')
            }
        results = check.check(feed, ['example'], '2020-01-01')
        self.assertEqual({'example': (check.PASSES, [])}, results)

    def test_plugin_fails_on_a_record_since_the_date(self):
        failing = record('Example <= 2.0 - Unauthenticated Stored Cross-Site '
                         'Scripting', published='2020-01-01 00:00:00')
        results = check.check({'new': failing}, ['example'], '2020-01-01')
        self.assertEqual(
                {'example': (check.FAILS, [(check.FAILS, failing)])},
                results
            )
