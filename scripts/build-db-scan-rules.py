#!/usr/bin/env python3
"""
Builds the default rule set of the db-scan command from free malware pattern
collections, into pressfence/databasescanning/rules/default-rules.json.

Usage, from the repository root:
    python3 scripts/build-db-scan-rules.py [--maldet-sigpack PATH]
        [--output PATH]

Every source is downloaded at each run. --maldet-sigpack reads Linux Malware
Detect's signature pack from a file instead, for networks that cannot reach
cdn.rfxn.com.

Each pattern becomes one rule per table, kept in its original form: a regular
expression, which db-scan compiles with Python's re, or one of maldet's hex
signatures. A rule's severity is "failure" or "warning", and
failures get lower IDs than warnings, because db-scan reports the first rule
in ID order that matches a row.
"""
import argparse
import io
import json
import os
import re
import sys
import tarfile
import urllib.request
import zipfile
import zlib
from typing import Dict, Iterator, List, Optional, Tuple

PLUGIN_ZIP_URL = 'https://downloads.wordpress.org/plugin/{slug}.zip'
KVNBBG_RULES_URL = 'https://raw.githubusercontent.com/Kvnbbg/' \
    'wp-malware-scanner/HEAD/src/Scanning/DefaultRules.php'
MALDET_SIGPACK_URL = 'https://cdn.rfxn.com/downloads/maldet-sigpack.tgz'

DEFAULT_OUTPUT = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        'pressfence', 'databasescanning', 'rules', 'default-rules.json'
    )

# Tables db-scan reads, without the site's prefix; TABLE_COLUMNS in
# pressfence/databasescanning/matching.py names the columns a rule tests.
TABLES = [
        'posts', 'postmeta', 'options', 'comments', 'usermeta', 'termmeta',
        'term_taxonomy'
    ]

# Tables holding content written in an editor, as against settings.
CONTENT_TABLES = ['posts', 'postmeta', 'comments', 'term_taxonomy']

FAILURE = 'Failure'
WARNING = 'Warning'
# The first digit of a rule's ID, so failures sort before warnings.
SEVERITY_PREFIX = {FAILURE: 1, WARNING: 2}

# Hosts of analytics and consent scripts, added to IsHacked's embed providers.
ANALYTICS_CONSENT_HOSTS = [
        'www.googletagmanager.com',
        'googletagmanager.com',
        'www.google-analytics.com',
        'ssl.google-analytics.com',
        'consent.cookiebot.com',
        'consentcdn.cookiebot.com',
        'cdn.cookielaw.org',
        'static.hotjar.com',
        'script.hotjar.com',
        'www.clarity.ms',
        'plausible.io',
        'cdn-cookieyes.com',
        'cookieyes.com',
    ]

# An embed as WordPress stores it when the provider is not one it trusts:
# wp_filter_oembed_result() keeps only a few attributes of the provider's
# iframe, sandboxes it and appends a secret to its src.
WORDPRESS_EMBED = (
        r'(?=[^>]*\bclass\s*=\s*\\?["\']wp-embedded-content\\?["\'])'
        r'(?=[^>]*\bsandbox\s*=\s*\\?["\']allow-scripts\\?["\'])'
        r'(?=[^>]*\bsecurity\s*=\s*\\?["\']restricted\\?["\'])'
        r'(?=[^>]*\bsrc\s*=\s*\\?["\'][^"\'>]*#\?secret=)'
        r'(?=[^>]*\bdata-secret\s*=)'
    )

# db-scan replaces this with the scanned site's own hosts; the same string is
# SITE_HOSTS_PLACEHOLDER in pressfence/databasescanning/scanner.py.
SITE_HOSTS_PLACEHOLDER = '__SITE_HOSTS__'

# maldet signature families kept: injected scripts and web pages. PHP code
# stored in any table is already a failure under IsHacked's rule.
MALDET_FAMILIES = ('js.', 'web.')


class Pattern:

    def __init__(
                self,
                source: str,
                name: str,
                severity: str,
                kind: str,
                value,
                tables: Optional[List[str]] = None,
                exceptions: Optional[List[str]] = None,
                option_name: Optional[str] = None
            ):
        """
        One thing to look for, before it is turned into one rule per table.

        @param source     Which collection the pattern comes from.
        @param name       What the pattern finds, as the collection words it.
        @param severity   FAILURE or WARNING.
        @param kind        'regex' (a PHP preg pattern with delimiters),
                           'text' (a case-insensitive substring), 'hex'
                           (maldet's hex bytes, * for any run of bytes) or
                           'bytes' (a list of strings, any of which matches,
                           case-sensitively).
        @param value       The pattern itself, in the form kind names.
        @param tables      Tables to scan, or None for every table in TABLES.
        @param exceptions  PHP preg patterns whose match clears the finding.
        @param option_name A PHP preg pattern the option's name must match,
                           for a pattern on the options table, or None.
        """
        self.source = source
        self.name = name
        self.severity = severity
        self.kind = kind
        self.value = value
        self.tables = tables if tables is not None else list(TABLES)
        self.exceptions = exceptions or []
        self.option_name = option_name


def download(url: str) -> bytes:
    request = urllib.request.Request(
            url,
            headers={'User-Agent': 'wordfence-cli db-scan rules builder'}
        )
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def plugin_file(slug: str, path: str) -> str:
    archive = zipfile.ZipFile(io.BytesIO(download(
            PLUGIN_ZIP_URL.format(slug=slug)
        )))
    return archive.read(f'{slug}/{path}').decode('utf-8')


def php_string(literal: str) -> str:
    """
    The value of a single-quoted PHP string literal, quotes included.

    @param literal The literal as it stands in the source, e.g. '\\'a\\''.
    @return The string PHP would build from it.
    """
    body = literal[1:-1]
    return re.sub(r"\\([\\'])", r'\1', body)


SINGLE_QUOTED = r"'(?:[^'\\]|\\.)*'"


def strip_php_comments(code: str) -> str:
    # Comments inside the arrays read below contain quotes of their own.
    code = re.sub(r'/\*.*?\*/', '', code, flags=re.S)
    return re.sub(r'^\s*//.*$', '', code, flags=re.M)


def block(code: str, start: str, end: str = ');') -> str:
    position = code.index(start)
    return code[position:code.index(end, position)]


def require(patterns: List[Pattern], source: str) -> List[Pattern]:
    # A source whose code has been restructured must stop the build, not
    # silently drop out of the rule set.
    if not patterns:
        raise RuntimeError(f'No patterns found in {source}')
    return patterns


def scanforge() -> List[Pattern]:
    data = json.loads(plugin_file(
            'scanforge-db-security', 'data/patterns.json'
        ))
    patterns = []
    for signature in data['malware']:
        text = ''.join(signature['parts'])
        if text == 'passthru(':
            # As a substring it also matches fpassthru(, which reads a file.
            patterns.append(Pattern(
                    'ScanForge Database Security', signature['id'], FAILURE,
                    'regex', r'/\bpassthru\(/i'
                ))
            continue
        patterns.append(Pattern(
                'ScanForge Database Security', signature['id'], FAILURE,
                'text', text
            ))
    for category, phrases in data['spam'].items():
        for phrase in phrases:
            patterns.append(Pattern(
                    'ScanForge Database Security', f'{category} spam',
                    WARNING, 'text', phrase
                ))
    return require(patterns, 'ScanForge Database Security')


def deep_malware_cleaner() -> List[Pattern]:
    code = strip_php_comments(plugin_file(
            'deep-malware-cleaner', 'app/Scanner/DatabaseScanner.php'
        ))
    patterns = []
    entries = re.findall(
            rf"'(\w+)'\s*=>\s*({SINGLE_QUOTED})",
            block(code, 'private static $patterns')
        )
    for name, literal in entries:
        value = php_string(literal)
        if name == 'db_hidden_iframe':
            # Without a word boundary, marginwidth="0" in WordPress's own
            # embed iframes counts as a zero width.
            value = value.replace('|width', r'|\bwidth') \
                .replace('|height', r'|\bheight')
        patterns.append(Pattern(
                'Deep Malware Cleaner', name, FAILURE, 'regex', value
            ))
    return require(patterns, 'Deep Malware Cleaner')


def guardian_gaze() -> List[Pattern]:
    code = strip_php_comments(plugin_file(
            'guardian-gaze', 'includes/class-guardian-gaze-db-scanner.php'
        ))
    patterns = []
    for variable in ('$exec_patterns', '$html_patterns'):
        entries = re.findall(
                rf"array\(\s*({SINGLE_QUOTED}),\s*({SINGLE_QUOTED}),"
                rf"\s*'(\w+)'\s*\)",
                block(code, f'private static {variable}', ');\n')
            )
        for name, literal, level in entries:
            if php_string(name) == 'Long Base64 Payload':
                # Its nested repetition exceeds MySQL's time limit for a
                # regular expression on ordinary rows, which aborts the scan.
                continue
            severity = WARNING if level in ('low', 'medium') else FAILURE
            value = php_string(literal)
            if php_string(name) == 'JavaScript URI XSS':
                # javascript:void(0) and javascript:; are links that do
                # nothing and leave the work to an onclick handler.
                value = value.replace(
                        'javascript:/',
                        r'javascript:(?!\s*(?:void\s*\(\s*0\s*\)|;)'
                        r'\s*[\'"])/'
                    )
            patterns.append(Pattern(
                    'Guardian Gaze', php_string(name), severity, 'regex',
                    value
                ))
    return require(patterns, 'Guardian Gaze')


def exploit_scanner() -> List[Pattern]:
    code = strip_php_comments(plugin_file(
            'exploit-scanner', 'exploit-scanner.php'
        ))
    patterns = []
    level_entry = rf"({SINGLE_QUOTED})\s*\]?\s*=>?\s*array\(\s*'level'\s*=>" \
        rf"\s*'(\w+)',\s*'desc'\s*=>\s*({SINGLE_QUOTED})"
    for literal, level, description in re.findall(level_entry, code):
        value = php_string(literal)
        if value.lower() in ('<script', '<iframe', '/<iframe/i'):
            # Bare script and iframe tags are left to the rules that check
            # the host a script or iframe loads from.
            continue
        if value.lower() in (
                    'display:', 'visibility:', '/display: ?none/i',
                    '/visibility: ?hidden/i'
                ):
            # Inline styles of page builders and form plugins.
            continue
        # The descriptions end in links to write-ups, e.g. <a ...>[1]</a>.
        description = re.sub(
                r'\s*<a\b.*', '', php_string(description), flags=re.S
            )
        if description == 'Possible output of restricted variables':
            # As published, "print" also starts inside words such as
            # "footprint", and the match may run across the whole value.
            value = r'/(?:\b(?:echo|print)\b|<\?=)[^;]{0,200}?' \
                r'(?:\$GLOBALS|\$_SERVER|\$_GET|\$_REQUEST|\$_POST)/i'
        patterns.append(Pattern(
                'Exploit Scanner', description,
                FAILURE if level == 'severe' else WARNING,
                'regex' if value.startswith('/') else 'text', value
            ))
    return require(patterns, 'Exploit Scanner')


def kvnbbg() -> List[Pattern]:
    code = download(KVNBBG_RULES_URL).decode('utf-8')
    patterns = []
    entries = re.findall(
            rf"new PatternRule\(\s*'(\w+)',\s*({SINGLE_QUOTED}),"
            rf"\s*({SINGLE_QUOTED}),\s*Severity::(\w+),\s*\[(.*?)\]\s*\)",
            code, re.S
        )
    for name, description, literal, level, exceptions in entries:
        if name == 'inline_script':
            # Left to the rules that check the host a script loads from.
            continue
        value = php_string(literal)
        if name == 'dangerous_exec':
            # system( is mostly English text, e.g. "source system(s)".
            value = value.replace('|system|', '|')
        severity = WARNING if level in ('Low', 'Medium') else FAILURE
        patterns.append(Pattern(
                'Kvnbbg/wp-malware-scanner', php_string(description),
                severity, 'regex', value,
                exceptions=[
                    php_string(exception) for exception
                    in re.findall(SINGLE_QUOTED, exceptions)
                ]
            ))
    return require(patterns, 'Kvnbbg/wp-malware-scanner')


def host_alternatives(hosts: List[str]) -> str:
    return '|'.join(re.escape(host) for host in sorted(set(hosts))) \
        + '|' + SITE_HOSTS_PLACEHOLDER


def ishacked() -> Tuple[List[Pattern], List[str]]:
    """
    @return The patterns, and the hosts whose scripts the IsHacked rules
            allow, which own_patterns() allows as well.
    """
    code = strip_php_comments(plugin_file(
            'ishacked', 'includes/class-ishacked-probe.php'
        ))
    script_hosts = [
            php_string(literal) for literal in re.findall(
                SINGLE_QUOTED, block(code, 'const EMBED_SCRIPTS')
            )
        ] + ANALYTICS_CONSENT_HOSTS
    frame_hosts = [
            php_string(literal) for literal in re.findall(
                SINGLE_QUOTED, block(code, 'const EMBED_FRAMES')
            )
        ] + script_hosts
    settings_checks = re.findall(
            rf"preg_match\(\s*({SINGLE_QUOTED})",
            block(code, 'function option_injections', 'return $out;')
        )
    if len(settings_checks) < 2 or len(script_hosts) <= \
            len(ANALYTICS_CONSENT_HOSTS):
        raise RuntimeError('No patterns found in IsHacked')
    # A src may sit in JSON (Elementor, oEmbed caches), where quotes and
    # slashes are escaped with a backslash.
    unknown_source = r'/<{tag}\b[^>]*?\bsrc\s*=\s*\\?["\']?' \
        r'(?:https?:)?\\?/\\?/(?!(?:{hosts})(?:[:/"\'\\\s>?#]|$))/i'
    return [
            Pattern(
                'IsHacked', 'PHP or encoded code stored in the database',
                FAILURE, 'regex', php_string(settings_checks[0])
            ),
            Pattern(
                'IsHacked', 'Obfuscated script stored in a setting',
                FAILURE, 'regex', php_string(settings_checks[1]),
                tables=['options']
            ),
            Pattern(
                'IsHacked', 'Script loaded from a domain that is not a '
                'known embed, analytics or consent provider', WARNING,
                'regex', unknown_source.format(
                    tag='script', hosts=host_alternatives(script_hosts)
                )
            ),
            Pattern(
                'IsHacked', 'Iframe loaded from a domain that is not a '
                'known embed provider', WARNING, 'regex',
                unknown_source.format(
                    tag='iframe', hosts=host_alternatives(frame_hosts)
                )
            ),
            Pattern(
                'IsHacked', 'Inline script stored in a setting', WARNING,
                'regex', r'/<script\b(?![^>]*\bsrc\s*=)[^>]*>\s*[^<\s]/i',
                tables=['options']
            ),
        ], script_hosts


def own_patterns(script_hosts: List[str]) -> List[Pattern]:
    """
    Patterns for injections the collections above miss, written for this
    tool and measured against js-malicious-dataset's injected scripts and
    the code Sucuri's blog shows stored in WordPress databases.

    @param script_hosts Hosts whose scripts the IsHacked rules allow.
    """
    # base64 of "<script" and of "base64_decode(" as each comes out at the
    # three positions a 3-byte base64 group can start at, without the
    # characters that depend on the bytes around them.
    base64_fragments = [
            'PHNjcmlw', 'xzY3Jp', '8c2NyaXB0', 'YmFzZTY0X2RlY29k',
            'Jhc2U2NF9kZWNvZGUo', 'iYXNlNjRfZGVjb2Rl'
        ]
    # A quoted absolute address on a host other than the ones named, such
    # as "https://other.example/" or, in JSON, \"https:\/\/other.example\/\".
    other_host = r'''\\?["'](?:https?:)?\\?/\\?/(?!(?:{hosts})''' \
        r'''(?:[:/"'\\\s>?#]|$))'''
    site_other_host = other_host.format(hosts=SITE_HOSTS_PLACEHOLDER)
    # PHP functions that malware reads back from an option to call them;
    # names that are also English words, such as system and exec, are left
    # out, as settings and image keywords store those as plain words.
    functions = [
            'create_function', 'base64_decode', 'gzinflate', 'gzuncompress',
            'gzdecode', 'str_rot13', 'strrev', 'file_put_contents',
            'file_get_contents', 'fwrite', 'fopen', 'tempnam',
            'sys_get_temp_dir', 'shell_exec', 'passthru', 'popen',
            'proc_open', 'call_user_func', 'call_user_func_array'
        ]
    return [
            Pattern(
                'Wordfence CLI fork', 'Script assembled from short '
                'hex-escaped strings', FAILURE, 'regex',
                r"""/(?:["'](?:\\x[0-9a-f]{2}){1,12}["']\s*[;+,)]"""
                r"""[^"'\\]{0,40}){12}/i"""
            ),
            Pattern(
                'Wordfence CLI fork', 'Code run through '
                'javascript-obfuscator', FAILURE, 'regex',
                r'/\b_0x[0-9a-f]{4,6}\b(?:[^_]{0,100}\b_0x[0-9a-f]{4,6}\b)'
                r'{19}/i'
            ),
            # Structured data (type application/ld+json) is never run by a
            # browser; only that tag is passed over, so a script beside it
            # still matches. Its slash is escaped in JSON page-builder data.
            Pattern(
                'Wordfence CLI fork', 'Inline script in post content',
                WARNING, 'regex',
                r'/<script\b(?![^>]*\bsrc\s*=)(?![^>]*\btype\s*=\s*\\?'
                r'["\']?application\\?\/ld\+json)[^>]*>\s*[^<\s]/i',
                tables=['posts', 'postmeta', 'term_taxonomy']
            ),
            # SocGholish stores its script reversed, as strrev(base64(...)).
            Pattern(
                'Wordfence CLI fork', 'Base64-encoded script tag or '
                'base64_decode call, forwards or reversed', FAILURE, 'bytes',
                base64_fragments + [
                    fragment[::-1] for fragment in base64_fragments
                ]
            ),
            # base64 of a serialized array starts with YTo, from "a:".
            Pattern(
                'Wordfence CLI fork', 'Option named by 32 hex digits holding '
                'a base64-encoded serialized array', FAILURE, 'regex',
                r'/^YTo/', tables=['options'],
                option_name=r'/^[0-9a-f]{32}$/i'
            ),
            # A whole value, or a string in a serialized array.
            Pattern(
                'Wordfence CLI fork', 'PHP function name stored as a value',
                FAILURE, 'regex',
                r'/^\s*(?:' + '|'.join(functions) + r')\s*$|"(?:'
                + '|'.join(functions) + r')";/i',
                tables=['options', 'postmeta', 'usermeta', 'termmeta']
            ),
            Pattern(
                'Wordfence CLI fork', 'Hidden or off-screen link', WARNING,
                'regex',
                r'''/<a\b[^>]*\bstyle\s*=\s*\\?["'][^"'>]*(?:display\s*:'''
                r'''\s*none|visibility\s*:\s*hidden|(?:left|top|text-indent)'''
                r'''\s*:\s*-\d{3,}px)|\bstyle\s*=\s*\\?["'][^"'>]*'''
                r'''(?:left|top|text-indent)\s*:\s*-\d{3,}px[^>]*>\s*'''
                r'''(?:<[^>]+>\s*){0,3}<a\b/i''',
                tables=CONTENT_TABLES
            ),
            Pattern(
                'Wordfence CLI fork', 'NDSW or NDSJ injector', FAILURE,
                'regex', r'/\bnds[jwx]\s*===\s*undefined/i'
            ),
            # String['from'+'Char'+'Code'], window['ev'+'al'].
            Pattern(
                'Wordfence CLI fork', 'Property name assembled from string '
                'pieces', FAILURE, 'regex',
                r'''/\[\s*\\?["'][a-z]{1,10}\\?["']\s*\+\s*\\?["']'''
                r'''[a-z]{1,10}\\?["']/i'''
            ),
            Pattern(
                'Wordfence CLI fork', 'Characters decoded with XOR', FAILURE,
                'regex',
                r'/fromCharCode\s*\([^()]{0,40}\^|charCodeAt\s*\([^()]{0,30}\)'
                r'\s*\^/i'
            ),
            Pattern(
                'Wordfence CLI fork', 'Code run through new Function()',
                FAILURE, 'regex', r'/\bnew\s+Function\s*\(/i'
            ),
            # base64 of "<?php" opening a value, or closing it reversed, and
            # of "(function" or "!function" anywhere; base64 is
            # case-sensitive.
            Pattern(
                'Wordfence CLI fork', 'Value that is base64 of PHP or of a '
                'JavaScript function', FAILURE, 'regex',
                r'/^\s*PD9waH|Haw9DP\s*$|KGZ1bmN0aW9u|IWZ1bmN0aW9u/'
            ),
            Pattern(
                'Wordfence CLI fork', 'Script loaded from a data: URI',
                FAILURE, 'regex',
                r'''/<script\b[^>]*\bsrc\s*=\s*\\?["']?\s*data:/i'''
            ),
            # IsHacked's obfuscated-script rule looks for atob() in options
            # only.
            Pattern(
                'Wordfence CLI fork', 'Base64 decoded by a script outside '
                'settings', FAILURE, 'regex', r'/\batob\s*\((?!\s*\))/i',
                tables=['posts', 'postmeta', 'comments', 'usermeta',
                        'termmeta', 'term_taxonomy']
            ),
            # Sign1 stores its domain as numbers XORed with a 5-digit key.
            Pattern(
                'Wordfence CLI fork', 'Array of five or more 5-digit numbers',
                FAILURE, 'regex', r'/\[\s*\d{5}(?:\s*,\s*\d{5}){4}/'
            ),
            # Fake captchas that have the visitor paste a command into the
            # Windows Run box or a terminal (ClickFix).
            Pattern(
                'Wordfence CLI fork', 'Command copied to the clipboard',
                FAILURE, 'regex',
                r'''/clipboard\.writeText\s*\([^)]{0,300}(?:powershell|'''
                r'''mshta|cmd(?:\.exe)?\s+\/c|\bcurl\s|\bwget\s|bash\s+-c|'''
                r'''\biex\b|invoke-)/i'''
            ),
            Pattern(
                'Wordfence CLI fork', 'Script reading payment card fields',
                FAILURE, 'regex',
                r'''/<script\b[^>]*>[^<]{0,5000}?\b(?:cc[-_]?(?:num|number|'''
                r'''cvv|cvc|exp)|card[-_]?(?:num|number)|cvv|cvc2?)\b/i'''
            ),
            Pattern(
                'Wordfence CLI fork', 'WebSocket opened by stored code',
                FAILURE, 'regex', r'/\bnew\s+WebSocket\s*\(/i'
            ),
            # Six letters written as \u0064\u006f..., which no JSON encoder
            # produces for plain letters.
            Pattern(
                'Wordfence CLI fork', 'Unicode-escaped ASCII letters',
                FAILURE, 'regex',
                r'/(?:\\?\\u00(?:[46][1-9a-f]|[57][0-9a])){6}/i'
            ),
            # []["filter"]["constructor"]("code") reaches Function.
            Pattern(
                'Wordfence CLI fork', 'Function reached through constructor',
                FAILURE, 'regex',
                r'''/\[\s*\\?["']constructor\\?["']\s*\]\s*\(/i'''
            ),
            Pattern(
                'Wordfence CLI fork', 'Remote module loaded by import()',
                FAILURE, 'regex', r'''/\bimport\s*\(\s*''' + other_host.format(
                    hosts=host_alternatives(script_hosts)
                ) + '/i'
            ),
            Pattern(
                'Wordfence CLI fork', 'Frame or object loaded from a data: '
                'URI', FAILURE, 'regex',
                r'''/<(?:iframe|frame|embed|object)\b[^>]*\b(?:src|data)'''
                r'''\s*=\s*\\?["']?\s*data:/i'''
            ),
            Pattern(
                'Wordfence CLI fork', 'Meta refresh to another site', FAILURE,
                'regex',
                r'''/<meta\b[^>]*http-equiv\s*=\s*\\?["']?refresh[^>]*'''
                # The address is not quoted inside content="0;url=...".
                r'''url\s*=\s*\\?["']?\s*'''
                + site_other_host[len(r'''\\?["']'''):] + '/i'
            ),
            # Sign1 and other cloakers act only on visitors arriving from a
            # search engine or social network, which the site owner rarely is.
            Pattern(
                'Wordfence CLI fork', 'Code acting only on visitors from '
                'search engines', FAILURE, 'regex',
                r'/document\.referrer[^;]{0,120}(?:google|bing|yahoo|yandex|'
                r'facebook|instagram)\./i'
            ),
            Pattern(
                'Wordfence CLI fork', 'Redirect to another site', FAILURE,
                'regex',
                r'/\blocation(?:\.href)?\s*=\s*' + site_other_host
                + r'|\blocation\.(?:replace|assign)\s*\(\s*' + site_other_host
                + '/i'
            ),
            Pattern(
                'Wordfence CLI fork', 'Timer given a string of code', FAILURE,
                'regex',
                r'''/\bset(?:Timeout|Interval)\s*\(\s*\\?["'][^"']{0,200}'''
                r'''[;(=]/i'''
            ),
            Pattern(
                'Wordfence CLI fork', 'Links in an element hidden by size or '
                'opacity', WARNING, 'regex',
                r'''/\bstyle\s*=\s*\\?["'](?:[^"'>]*(?:font-size|opacity)'''
                r'''\s*:\s*0(?![.\d])|(?=[^"'>]*overflow\s*:\s*hidden)'''
                r'''[^"'>]*\b(?:max-)?height\s*:\s*0(?![.\d]))[^>]*>\s*'''
                r'''(?:<[^>]+>\s*){0,3}<a\b/i''',
                tables=CONTENT_TABLES
            ),
            # Balada Injector and others rewrite the site's own address.
            Pattern(
                'Wordfence CLI fork', 'Site address holding markup', FAILURE,
                'regex', r'''/[<>"'\s]/''', tables=['options'],
                option_name=r'/^(?:siteurl|home)$/'
            ),
        ]


def maldet(sigpack_path: Optional[str]) -> Tuple[List[Pattern], int]:
    data = open(sigpack_path, 'rb').read() if sigpack_path \
        else download(MALDET_SIGPACK_URL)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        lines = archive.extractfile('sigs/hex.dat').read().decode()
    patterns = []
    skipped = 0
    for line in lines.splitlines():
        signature, _, name = line.rpartition(':')
        family = name.replace('{HEX}', '')
        if not family.startswith(MALDET_FAMILIES):
            continue
        # Only "*" (any run of bytes) can be matched without a regular
        # expression over raw bytes, which MySQL does not run.
        if not re.fullmatch(r'[0-9a-fA-F*]+', signature):
            skipped += 1
            continue
        patterns.append(Pattern(
                'Linux Malware Detect', family, FAILURE, 'hex', signature
            ))
    return require(patterns, 'Linux Malware Detect'), skipped


def exclude_empty_calls(pattern: Pattern) -> None:
    """
    Stops a function call with nothing between its parentheses from matching,
    as in "eval()'d code" in a stack trace or "readfile()" in a changelog: a
    dangerous function is only dangerous when it is given something to run.

    @param pattern Changed in place. A text ending in "(" becomes a regular
                   expression; a function definition such as
                   "function systemLoad(" is left as it is.
    """
    if pattern.kind == 'text' and pattern.value.endswith('(') \
            and not pattern.value.startswith('function '):
        pattern.kind = 'regex'
        pattern.value = '/' + re.escape(pattern.value) + '/i'
    if pattern.kind == 'regex':
        # An escaped "(" that ends the pattern or one of its alternatives.
        pattern.value = re.sub(
                r'(?<!\\)(\\\()(?=/|\||\))', r'\1(?!\\s*\\))',
                pattern.value
            )


def exclude_wordpress_embeds(pattern: Pattern) -> None:
    """
    Stops an iframe rule from matching WordPress's own embeds of other posts.

    @param pattern Changed in place when its regular expression starts an
                   iframe tag.
    """
    if pattern.kind == 'regex' and '<iframe' in pattern.value:
        pattern.value = re.sub(
                r'<iframe(?:\\b)?',
                lambda match: r'<iframe\b(?!' + WORDPRESS_EMBED + ')',
                pattern.value,
                count=1
            )


def without_atomic_groups(body: str) -> str:
    """
    Rewrites each atomic group (?>X) as (?:(?=(?P<atomicN>X))(?P=atomicN)),
    which matches the same text and which re compiles before Python 3.11.
    A lookahead never backtracks into what it matched, so the backreference
    then consumes X exactly as the atomic group would, and the outer group
    keeps a quantifier after (?>X) applying to both. The added group is a
    capturing one, so each numbered backreference to a later group goes up
    by one: in '(a)(?>b)(c)\\2', \\2 becomes \\3.

    @param body A regular expression without delimiters and modifiers.
    @return The expression without atomic groups.
    """
    count = 0
    while True:
        # Every unescaped parenthesis outside a character class, with the
        # number of capturing groups it is preceded by.
        parentheses = []
        captures = 0
        in_class = False
        index = 0
        while index < len(body):
            character = body[index]
            if character == '\\':
                index += 2
                continue
            if in_class:
                if character == ']' and body[index - 1] != '[' \
                        and body[index - 2:index] != '[^':
                    in_class = False
            elif character == '[':
                in_class = True
            elif character in '()':
                parentheses.append((index, captures))
                if character == '(' and (
                            body[index + 1:index + 2] != '?'
                            or body[index + 1:index + 4] == '?P<'
                        ):
                    captures += 1
            index += 1
        start = next(
                (item for item in parentheses
                 if body.startswith('(?>', item[0])),
                None
            )
        if start is None:
            return body
        depth = 0
        for index, _ in parentheses[parentheses.index(start):]:
            depth += 1 if body[index] == '(' else -1
            if depth == 0:
                end = index
                break
        count += 1
        name = f'atomic{count}'
        group_number = start[1] + 1
        inner = body[start[0] + 3:end]
        body = body[:start[0]] \
            + f'(?:(?=(?P<{name}>{inner}))(?P={name}))' \
            + body[end + 1:]
        body = re.sub(
                r'(?<!\\)((?:\\\\)*)\\([1-9][0-9]?)',
                lambda match, number=group_number: match.group(1) + '\\'
                + str(
                    int(match.group(2))
                    + (1 if int(match.group(2)) >= number else 0)
                ),
                body
            )


def php_regex(pattern: str) -> Dict[str, str]:
    """
    A PHP preg pattern as the pattern and flags db-scan compiles with re.

    @param pattern The pattern with its delimiters and modifiers, e.g. '/a/i'.
    @return 'pattern', and 'flags' with any of the modifiers i, m, s and x.
    """
    delimiter = pattern[0]
    closing = {'(': ')', '{': '}', '[': ']', '<': '>'}.get(
            delimiter, delimiter
        )
    end = pattern.rindex(closing)
    body, modifiers = pattern[1:end], pattern[end + 1:]
    if 'U' in modifiers:
        # re has no ungreedy modifier; the patterns using it only quantify
        # with + and *, so those are made lazy one by one.
        body = re.sub(r'(?<!\\)([+*])(?!\?)', r'\1?', body)
    body = without_atomic_groups(body)
    flags = ''.join(flag for flag in 'imsx' if flag in modifiers)
    return {'pattern': body, 'flags': flags} if flags else {'pattern': body}


def rule_match(pattern: Pattern) -> Dict:
    """
    @param pattern The pattern of one rule.
    @return The rule's kind ('regex' or 'hex'), its pattern and flags, and
            'unless' and 'option_name' when the pattern has them.
    """
    if pattern.kind == 'regex':
        match = {'kind': 'regex', **php_regex(pattern.value)}
    elif pattern.kind == 'text':
        match = {
                'kind': 'regex',
                'pattern': re.escape(pattern.value),
                'flags': 'i'
            }
    elif pattern.kind == 'bytes':
        match = {
                'kind': 'regex',
                'pattern': '|'.join(
                    re.escape(value) for value in pattern.value
                )
            }
    else:
        match = {'kind': 'hex', 'pattern': pattern.value}
    if pattern.exceptions:
        match['unless'] = [php_regex(value) for value in pattern.exceptions]
    if pattern.option_name is not None:
        match['option_name'] = php_regex(pattern.option_name)
    return match


def rules(patterns: List[Pattern]) -> Iterator[Dict]:
    seen = set()
    identifiers = set()
    for pattern in patterns:
        value = tuple(pattern.value) if isinstance(pattern.value, list) \
            else pattern.value
        key = (pattern.kind, value, tuple(pattern.exceptions))
        if key in seen:
            continue
        seen.add(key)
        for table in pattern.tables:
            # IDs are derived from the pattern so that they stay the same
            # across rebuilds for --exclude-rules and --include-rules.
            digest = zlib.crc32(repr((key, table)).encode()) % 100000000
            identifier = SEVERITY_PREFIX[pattern.severity] * 100000000 \
                + digest
            if identifier in identifiers:
                raise RuntimeError(f'Duplicate rule ID {identifier}')
            identifiers.add(identifier)
            yield {
                    'id': identifier,
                    'tables': [table],
                    **rule_match(pattern),
                    'severity': pattern.severity.lower(),
                    'description': pattern.name,
                    'source': pattern.source
                }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--maldet-sigpack')
    parser.add_argument('--output', default=DEFAULT_OUTPUT)
    arguments = parser.parse_args()
    maldet_patterns, skipped = maldet(arguments.maldet_sigpack)
    ishacked_patterns, script_hosts = ishacked()
    patterns = ishacked_patterns + scanforge() + deep_malware_cleaner() \
        + guardian_gaze() + exploit_scanner() + kvnbbg() \
        + own_patterns(script_hosts) + maldet_patterns
    for pattern in patterns:
        exclude_empty_calls(pattern)
        exclude_wordpress_embeds(pattern)
    rule_set = sorted(rules(patterns), key=lambda rule: rule['id'])
    os.makedirs(os.path.dirname(arguments.output), exist_ok=True)
    with open(arguments.output, 'w') as file:
        json.dump(rule_set, file, indent=1)
        file.write('\n')
    print(
            f'{len(rule_set)} rules written to {arguments.output}; '
            f'{skipped} maldet signatures skipped for using wildcards '
            'other than *',
            file=sys.stderr
        )
    return 0


if __name__ == '__main__':
    sys.exit(main())
