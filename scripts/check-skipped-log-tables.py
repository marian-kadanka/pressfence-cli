#!/usr/bin/env python3
"""
Checks plugins against the first rule for db-scan's skipped log tables: the
Wordfence Intelligence vulnerability feed must record no unauthenticated
stored cross-site scripting in the plugin published since a date, 1 January
2020 by default. docs/db-scan/Skipped-log-tables.md describes the whole
review this check is one step of.

Usage, from the repository root:
    python3 scripts/check-skipped-log-tables.py FEED [--since YYYY-MM-DD]
        [--slug SLUG ...]

FEED is a copy of the production feed saved to a file; the script sends no
request. Without --slug it checks every plugin of SKIPPED_LOG_TABLES in
pressfence/databasescanning/scanner.py, by the wordpress.org slugs in SLUGS
below; with --slug it checks the plugins named, such as candidates for the
list.

Each plugin is reported as "passes", "FAILS" when a record's text names
unauthenticated attackers and stored scripts, or "CHECK" when a record may
be one but does not say so, which a person decides by reading it. The exit
status is 0 when every plugin passes and 1 otherwise.
"""
import argparse
import json
import os
import re
import sys
import textwrap
from typing import Dict, Iterable, List, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                '..'))

from pressfence.databasescanning.scanner import \
    SKIPPED_LOG_TABLES  # noqa: E402

# The wordpress.org slug of each plugin of SKIPPED_LOG_TABLES, by the name
# used there; the feed names plugins by slug.
SLUGS = {
        'Wordfence': 'wordfence',
        'Redirection': 'redirection',
        'Security Optimizer': 'sg-security',
        'Solid Security': 'better-wp-security',
        'Statify': 'statify',
        'Simple History': 'simple-history',
        'Stream': 'stream',
        'Burst Statistics': 'burst-statistics',
        'Koko Analytics': 'koko-analytics',
        'CloudSecure WP Security': 'cloudsecure-wp-security',
        'Defender': 'defender-security',
        'Loginizer': 'loginizer',
        'Email Log': 'email-log',
        'SureMail': 'suremails',
        'WP Mail SMTP': 'wp-mail-smtp',
        'Easy WP SMTP': 'easy-wp-smtp',
        'FiboSearch': 'ajax-search-for-woocommerce',
        'Ajax Search Lite': 'ajax-search-lite',
        'Redirect Redirection': 'redirect-redirection',
        'All in One SEO': 'all-in-one-seo-pack'
    }

PASSES = 'passes'
FAILS = 'FAILS'
CHECK = 'CHECK'

XSS_TITLE = re.compile(
        r'Cross[- ]Site Scripting|XSS|HTML Injection', re.IGNORECASE
    )
# Kinds of cross-site scripting that store nothing, or that a logged-in user
# has to be tricked into storing.
NOT_STORED_TITLE = re.compile(
        r'Reflected|Request Forgery|DOM[- ]Based|PostMessage|Self[- ]',
        re.IGNORECASE
    )
AUTHENTICATED_TITLE = re.compile(
        r'\bAuthenticated\b|\((?:Subscriber|Contributor|Author|Editor|Shop'
        r'|Admin|Administrator)', re.IGNORECASE
    )
AUTHENTICATED_TEXT = re.compile(
        r'\bauthenticated attackers|\bauthorized attackers|high privilege'
        r'|administrator privileges', re.IGNORECASE
    )


def classify(record: Dict) -> str:
    """
    Classifies one feed record by its title, description and CVSS vector.
    The title and the description decide over the vector where they
    disagree: some records carry PR:N, no privileges required, beside a
    description that names administrators.

    @param record One vulnerability of the feed.
    @return FAILS for unauthenticated stored cross-site scripting, CHECK
            for a record that may be one but does not say so, and PASSES
            for any other record.
    """
    title = record.get('title') or ''
    description = record.get('description') or ''
    text = title + ' ' + description
    cwe = (record.get('cwe') or {}).get('id')
    if cwe not in (79, 80) and not XSS_TITLE.search(title):
        return PASSES
    if NOT_STORED_TITLE.search(title):
        return PASSES
    if 'unauthenticated' in title.lower():
        access = 'anonymous'
    elif AUTHENTICATED_TITLE.search(title):
        access = 'logged in'
    elif re.search(r'unauthenticated|unauthorized attackers|remote attackers',
                   description, re.IGNORECASE):
        access = 'anonymous'
    elif AUTHENTICATED_TEXT.search(description):
        access = 'logged in'
    else:
        vector = (record.get('cvss') or {}).get('vector') or ''
        access = 'unknown' if 'PR:N' in vector else 'logged in'
    if access == 'logged in':
        return PASSES
    if access == 'anonymous' and re.search(r'\bstored\b', text,
                                           re.IGNORECASE):
        return FAILS
    return CHECK


def check(
            feed: Dict[str, Dict],
            slugs: Iterable[str],
            since: str
        ) -> Dict[str, Tuple[str, List[Tuple[str, Dict]]]]:
    """
    @param feed  The feed, by record ID, as the production feed holds it.
    @param slugs The wordpress.org slugs of the plugins to check.
    @param since The first publication date counted, as YYYY-MM-DD.
    @return Slug => the plugin's verdict, and the records that FAIL or need
            a CHECK, each with its classification, oldest first.
    """
    slugs = list(slugs)
    findings = {slug: [] for slug in slugs}
    for record in feed.values():
        if (record.get('published') or '')[:10] < since:
            continue
        for software in record.get('software', []):
            slug = software.get('slug')
            if software.get('type') != 'plugin' or slug not in findings:
                continue
            verdict = classify(record)
            if verdict != PASSES:
                findings[slug].append((verdict, record))
    results = {}
    for slug in slugs:
        records = sorted(findings[slug],
                         key=lambda item: item[1].get('published') or '')
        verdicts = {verdict for verdict, _ in records}
        verdict = FAILS if FAILS in verdicts else \
            CHECK if CHECK in verdicts else PASSES
        results[slug] = (verdict, records)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(
            description='Checks plugins against the vulnerability feed rule '
                        'for db-scan\'s skipped log tables.'
        )
    parser.add_argument('feed', help='The production feed saved to a file.')
    parser.add_argument('--since', default='2020-01-01',
                        help='The first publication date counted, '
                             'YYYY-MM-DD.')
    parser.add_argument('--slug', action='append', default=[],
                        help='A wordpress.org slug to check instead of the '
                             'plugins of SKIPPED_LOG_TABLES; repeatable.')
    arguments = parser.parse_args()
    missing = set(SKIPPED_LOG_TABLES) - set(SLUGS)
    if missing:
        print(f'SLUGS has no slug for: {", ".join(sorted(missing))}',
              file=sys.stderr)
        return 2
    if arguments.slug:
        names = {slug: slug for slug in arguments.slug}
    else:
        names = {SLUGS[name]: name for name in SKIPPED_LOG_TABLES}
    with open(arguments.feed, encoding='utf-8') as file:
        feed = json.load(file)
    results = check(feed, names, arguments.since)
    for slug, (verdict, records) in results.items():
        label = slug if names[slug] == slug else f'{names[slug]} ({slug})'
        print(f'{label}: {verdict}')
        for record_verdict, record in records:
            vector = (record.get('cvss') or {}).get('vector') or 'no CVSS'
            print(f'    {record_verdict} {record.get("published", "")[:10]} '
                  f'{record.get("title")}')
            print(f'        {vector}')
            print(textwrap.indent(
                    textwrap.fill(record.get('description') or '', 100),
                    '        '
                ))
            for reference in record.get('references', [])[:1]:
                print(f'        {reference}')
    return 0 if all(verdict == PASSES for verdict, _ in results.values()) \
        else 1


if __name__ == '__main__':
    sys.exit(main())
