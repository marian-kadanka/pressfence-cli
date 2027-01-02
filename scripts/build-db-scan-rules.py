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

Each pattern becomes one rule, which db-scan applies to every text column of
every table, kept in its original form: a regular expression, which db-scan
compiles with Python's re, or one of maldet's hex signatures. A rule's
severity is "failure" or "warning", and failures get lower IDs than warnings,
because db-scan reports a row under the first rule in ID order that matches
it.

A rule is left out when another rule, at least as severe, matches every text
built from it: the row is then reported anyway.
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
from collections import Counter
from functools import lru_cache
from typing import Callable, Dict, Iterator, List, Optional, Tuple

try:
    from re import _parser as regex_parser, _constants as regex_constants
except ImportError:  # Python before 3.11
    import sre_parse as regex_parser
    import sre_constants as regex_constants

PLUGIN_ZIP_URL = 'https://downloads.wordpress.org/plugin/{slug}.zip'
KVNBBG_RULES_URL = 'https://raw.githubusercontent.com/Kvnbbg/' \
    'wp-malware-scanner/HEAD/src/Scanning/DefaultRules.php'
MALDET_SIGPACK_URL = 'https://cdn.rfxn.com/downloads/maldet-sigpack.tgz'

DEFAULT_OUTPUT = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        'pressfence', 'databasescanning', 'rules', 'default-rules.json'
    )

FAILURE = 'Failure'
WARNING = 'Warning'

# Hosts of analytics and consent scripts, added to the hosts IsHacked trusts
# for scripts (EMBED_SCRIPTS); iframes are trusted only from its EMBED_FRAMES.
# CookieYes's hosts are not among them: its banner keeps forms in the HTML an
# account writes, and its Basic plan, bought online, adds the account's CSS.
ANALYTICS_CONSENT_HOSTS = [
        'cdn.cookielaw.org',
        'static.hotjar.com',
        'script.hotjar.com',
        'www.clarity.ms',
        'plausible.io',
    ]

# Hosts of embed players, added to the hosts IsHacked trusts for iframes
# (EMBED_FRAMES). Each serves only its provider's player: Amazon Music on each
# of its country sites, Apple Music, Kindle book previews, which WordPress
# embeds from Amazon's oEmbed endpoints as they come, and Mixcloud, whose
# www.mixcloud.com/widget/iframe/ redirects to player-widget.mixcloud.com and
# whose other pages refuse to be framed by another site.
EMBED_PLAYER_HOSTS = [
        'music.amazon.com',
        'music.amazon.co.uk',
        'music.amazon.de',
        'music.amazon.fr',
        'music.amazon.it',
        'music.amazon.es',
        'music.amazon.co.jp',
        'music.amazon.in',
        'music.amazon.com.au',
        'music.amazon.ca',
        'music.amazon.com.mx',
        'music.amazon.com.br',
        'embed.music.apple.com',
        'read.amazon.com',
        'read.amazon.co.uk',
        'read.amazon.com.au',
        'read.amazon.in',
        'www.mixcloud.com',
        'player-widget.mixcloud.com',
    ]

# Hosts IsHacked's embed providers list that are left out: a script or
# iframe loaded from them is reported. A Looker Studio report can show a page
# of any address in a "URL embed" component; on fast.wistia.net a video's
# "Call to action" can be HTML its owner writes, with forms and iframes of any
# address, shown by Wistia's player.
UNTRUSTED_HOSTS = {
        'lookerstudio.google.com',
        'datastudio.google.com',
        'fast.wistia.net',
    }

# Hosts IsHacked's embed providers list for iframes that are left out of that
# list only. www.tiktok.com shows its sign-in form, with a password field, in
# another site's frame; its embed script stays trusted. www.google.com and
# maps.google.com show, at /url?q=<address>, a redirect notice for any
# address in another site's frame; TRUSTED_FRAME_PATHS lets their maps in.
UNTRUSTED_FRAME_HOSTS = {
        'www.tiktok.com',
        'www.google.com',
        'maps.google.com',
    }

# Addresses trusted for iframes on a host that is not trusted as a whole,
# each with whether paths below it are trusted too: Google Maps embeds
# (/maps/embed, and /maps/embed/v1/ of the Maps Embed API), the maps users
# draw with My Maps (/maps/d/embed, /maps/d/u/0/embed), and the older
# maps.google.com/maps?...&output=embed, which redirects to /maps/embed. A
# path below one may hold only letters, digits, _ and -: browsers resolve
# /maps/embed/../../url, and its %2e%2e form, to www.google.com/url.
TRUSTED_FRAME_PATHS = [
        ('www.google.com/maps/embed', True),
        ('www.google.com/maps/d', True),
        ('maps.google.com/maps', False),
    ]

# What may follow a trusted host in an address: a port, then the end of the
# host. A colon followed by anything else would start a user name, as in
# https://www.youtube.com:x@other.example/, which Firefox and WebKit load
# from other.example. A tab or line break does not end the host either,
# because browsers remove them from an address. A backtick closes an address
# written as a JavaScript template string.
HOST_END = r'''(?::\d+)?(?:[/"'`\\ >?#]|$)'''

# A tag is read attribute by attribute, as a browser reads it, so that a name
# inside another attribute's name or value, as in data-src="x" or
# title="src=x", is not taken for the attribute itself. A quote may be
# escaped, as in JSON page-builder data; the quote that closes a value is
# matched without its backslash, so that each value matches in one way only.
_NAME_CHAR = r'''[^\s/>="'\\]'''


def _attribute(name_check: str, space: str = r'\s') -> str:
    """
    @param name_check A lookahead the attribute's name must pass, written
                      with {end} where the name has to end.
    @param space      What a space around the attribute's = is written as:
                      [\\s] in a part of a rule that allow_comments() must
                      leave as it is, as a CSS comment there is no space to
                      a browser.
    @return An attribute, its name whole and its value, if it has one, after
            any space or slash.
    """
    end = f'(?!{_NAME_CHAR})'
    return r'[\s/]*' + name_check.format(end=end) + _NAME_CHAR + '+' + end \
        + '(?:' + space + '*=' + space + r'*(?:\\?"[^"]*"|\\?' + "'[^']*'|" \
        + r'''[^\s>"'\\][^\s>]*(?![^\s>])))?'''


def _first_attribute(name: str, value: str) -> str:
    """
    @param name  An attribute's name.
    @param value What its value must be, quotes included.
    @return A lookahead, read from just after a tag's name, that the tag's
            first attribute of that name has that value: a browser uses the
            first and ignores any later one.
    """
    return '(?=(?:' + _attribute('(?!' + name + '{end})', r'[\s]') \
        + r')*[\s/]*' + name + f'(?!{_NAME_CHAR})' + r'[\s]*=[\s]*' + value \
        + ')'


def _has_attribute(name: str) -> str:
    """
    @param name An attribute's name.
    @return A lookahead, read from just after a tag's name, that the tag has
            an attribute of that name, with a value or without one, as the
            hidden attribute is usually written.
    """
    return '(?=(?:' + _attribute('(?!' + name + '{end})', r'[\s]') \
        + r')*[\s/]*' + name + f'(?!{_NAME_CHAR})' + ')'


def _quoted(content: str) -> str:
    """
    @param content A value without its quotes, as a regular expression in
                   which {q} stands for the quote around it.
    @return The value quoted with " or ', its quotes possibly escaped with a
            backslash as in JSON.
    """
    return '(?:' + '|'.join(
            r'\\?' + q + content.format(q=q) + r'\\?' + q
            for q in ('"', "'")
        ) + ')'


# An embed as WordPress stores it when the provider is not one it trusts:
# wp_filter_oembed_result() keeps only a few attributes of the provider's
# iframe, sandboxes it and appends a secret to its src.
WORDPRESS_EMBED = _first_attribute('class', _quoted('wp-embedded-content')) \
    + _first_attribute('sandbox', _quoted('allow-scripts')) \
    + _first_attribute('security', _quoted('restricted')) \
    + _first_attribute('src', _quoted(r'[^{q}]*#\?secret=[^{q}]*')) \
    + _first_attribute('data-secret', '')

# db-scan replaces this with the scanned site's own hosts; the same string is
# SITE_HOSTS_PLACEHOLDER in pressfence/databasescanning/scanner.py.
SITE_HOSTS_PLACEHOLDER = '__SITE_HOSTS__'

# A script tag with code of its own, as against one loading a file. A browser
# runs the code unless the tag has a src attribute or its first type
# attribute is application/ld+json, structured data; the type's slash may be
# escaped as in JSON. The code may open with <!--, which a browser reads as a
# comment to the end of the line, not as markup.
INLINE_SCRIPT = '/<script(?=[\\s/>])(?:' \
    + _attribute('(?!(?:src|type){end})') + ')*(?:' \
    + _attribute(r'''(?=type{end})(?!type\s*=\s*\\?["']?'''
                 r'''application\\?/ld\+json)''') \
    + '(?:' + _attribute('(?!src{end})') + ')*)?' \
    + r'[\s/]*>\s*(?:[^<\s]|<!--)/i'


def tagged_call(function: str) -> str:
    r"""
    JavaScript calls a function written right before a string in backticks,
    without parentheses: setTimeout`code` calls setTimeout(['code']), which
    runs the code as setTimeout('code') does. Markdown writes code in a text
    between backticks, as `setTimeout` or `window.setTimeout`, which Jetpack
    stores as it is in post_content_filtered; a call is therefore not taken
    where a backtick stands before the function or the objects in front of
    it, which code never has there.

    @param function The function's name, objects in front of it included,
                    as a regular expression, such as document\s*\.\s*write.
    @return The call, with any objects written in front of the function, up
            to the backtick that opens the string, which it does not take.
            The spaces around those objects' dots are written [\s], which
            allow_comments() leaves as it is: a // comment there would be
            read to the end of a line after every word, which takes minutes
            on a line of millions of characters. Where a comment stands by
            such a dot, the call is still found from the function's name.
    """
    return r'(?<![\w$`])(?<![\w$]\.)(?:[\w$]+[\s]*\.[\s]*)*' + function \
        + r'\s*(?=`)'


# maldet signature families kept: injected scripts and web pages. PHP code
# stored in any table is already a failure under IsHacked's rule.
MALDET_FAMILIES = ('js.', 'web.')

# Each rule's ID, version, fingerprint and whether it is general, by its
# collection and the collection's own name for it. A general rule finds code
# or text that legitimate content also holds, worth a look only; a specific
# one finds a particular technique or a known piece of malware, and heads a
# row both match. The ID stays when the rule is adjusted. The
# fingerprint is a checksum of what the rule looks for and of its severity:
# when it changes, the build stops and prints the entry with the new one, to
# be pasted here with the version raised when the change should bring rows
# the db-scan baseline accepts back into the report, and kept otherwise. A
# new rule needs an entry before the build writes it.
RULE_REGISTRY: Dict[Tuple[str, str], Tuple[str, int, str, bool]] = {
        ('Deep Malware Cleaner', 'db_hidden_iframe'): (
            'deep-malware-cleaner-hidden-iframe', 2, 'db0418ad', False
        ),
        ('Deep Malware Cleaner', 'db_js_eval_decoded'): (
            'deep-malware-cleaner-eval-decoded', 2, 'd8208b5a', False
        ),
        ('Deep Malware Cleaner', 'db_script_obfuscated'): (
            'deep-malware-cleaner-obfuscated-script', 2, '4cf59e2a', False
        ),
        (
            'Exploit Scanner',
            'Decodes text using uuencoding. Could be used to hide '
            'malicious code.'
        ): ('exploit-scanner-uudecode', 2, '5b1bb240', True),
        (
            'Exploit Scanner',
            'Decodes/encodes text using ROT13. Could be used to hide '
            'malicious code.'
        ): ('exploit-scanner-str-rot13', 2, '4fd87a67', True),
        ('Exploit Scanner', 'Possible database table deletion'): (
            'exploit-scanner-drop-table', 2, 'aeca5f9c', True
        ),
        ('Exploit Scanner', 'Possible output of restricted variables'): (
            'exploit-scanner-request-variable-output', 2, 'bfabffaa', True
        ),
        (
            'Exploit Scanner',
            'Tells a hacker what operating system your server is '
            'running'
        ): ('exploit-scanner-uname', 2, '6e40c8e5', True),
        (
            'Exploit Scanner',
            'The e modifier in preg_replace can be used to execute '
            'malicious code'
        ): ('exploit-scanner-preg-replace-e', 2, 'd5facebb', False),
        (
            'Exploit Scanner',
            'This may be a script used by hackers to get control of '
            'your server'
        ): ('exploit-scanner-shellbot', 2, '244f2699', False),
        (
            'Exploit Scanner',
            'Used by malicious scripts to decode previously obscured '
            'data/programs'
        ): ('exploit-scanner-base64-decode', 2, '8a4d73fb', True),
        ('Guardian Gaze', 'Compressed Payload Execution'): (
            'guardian-gaze-compressed-payload', 2, 'e1b39d7a', False
        ),
        ('Guardian Gaze', 'Hidden Iframe'): (
            'guardian-gaze-hidden-iframe', 2, '61000403', False
        ),
        ('Guardian Gaze', 'Inline Event XSS'): (
            'guardian-gaze-inline-event-xss', 2, '4635db2d', True
        ),
        ('Guardian Gaze', 'JavaScript URI XSS'): (
            'guardian-gaze-javascript-uri-xss', 2, 'e6440d60', True
        ),
        ('Guardian Gaze', 'Obfuscated Character Payload'): (
            'guardian-gaze-chr-payload', 2, '37efdf46', False
        ),
        ('Guardian Gaze', 'PHP Backdoor Injection'): (
            'guardian-gaze-php-backdoor', 2, '47fa53a9', False
        ),
        ('Guardian Gaze', 'SEO Spam'): (
            'guardian-gaze-seo-spam', 2, 'c5139f5d', True
        ),
        ('Guardian Gaze', 'Shell Command With User Input'): (
            'guardian-gaze-shell-command-user-input', 2, '658e8463', False
        ),
        ('Guardian Gaze', 'Suspicious Hex Encoding'): (
            'guardian-gaze-hex-encoding', 2, '6e3e4cff', True
        ),
        (
            'IsHacked',
            'Iframe loaded from a domain that is not a trusted embed '
            'provider'
        ): ('ishacked-untrusted-iframe', 3, '668c2843', True),
        ('IsHacked', 'Inline script'): (
            'ishacked-inline-script', 2, 'abbd85a3', True
        ),
        ('IsHacked', 'Obfuscated script'): (
            'ishacked-obfuscated-script', 2, 'ccf87173', True
        ),
        ('IsHacked', 'PHP or encoded code stored in the database'): (
            'ishacked-php-or-encoded-code', 2, '79405048', True
        ),
        (
            'IsHacked',
            'Script loaded from a domain that is not a trusted embed,'
            ' analytics or consent provider'
        ): ('ishacked-untrusted-script', 3, '5b2fb55b', True),
        ('Kvnbbg/wp-malware-scanner', 'dangerous_exec'): (
            'kvnbbg-dangerous-exec', 2, '467eccd4', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'document_write'): (
            'kvnbbg-document-write', 2, '64a117e8', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'eval_usage'): (
            'kvnbbg-eval-usage', 2, 'a21523ac', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'obfuscated_php_chain'): (
            'kvnbbg-obfuscated-php-chain', 2, '8945f52c', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'remote_code_loader'): (
            'kvnbbg-remote-code-loader', 2, '37158eb2', True
        ),
        ('Linux Malware Detect', 'js.downloader.email-phishing.148'): (
            'maldet-js-downloader-email-phishing-148', 2, 'e7ab8840', False
        ),
        ('Linux Malware Detect', 'js.inject.doubletap.c2.152'): (
            'maldet-js-inject-doubletap-c2-152', 2, '2d2addff', False
        ),
        ('Linux Malware Detect', 'js.inject.fakejquery02.153'): (
            'maldet-js-inject-fakejquery02-153', 2, '32e162fd', False
        ),
        ('Linux Malware Detect', 'js.inject.webrtcskim.c2ip.154'): (
            'maldet-js-inject-webrtcskim-c2ip-154', 2, 'bdd28f09', False
        ),
        ('Linux Malware Detect', 'js.inject.webrtcskim.icepass.155'): (
            'maldet-js-inject-webrtcskim-icepass-155', 2, '9135c61c', False
        ),
        ('Linux Malware Detect', 'js.inject.webrtcskim.sdp.156'): (
            'maldet-js-inject-webrtcskim-sdp-156', 2, '54e21822', False
        ),
        ('Linux Malware Detect', 'js.malware.generic.157'): (
            'maldet-js-malware-generic-157', 2, 'b0a6d191', False
        ),
        ('Linux Malware Detect', 'web.exploit.generic.1044'): (
            'maldet-web-exploit-generic-1044', 2, 'ab75c0e8', False
        ),
        ('Linux Malware Detect', 'web.exploit.sqlinj.1047'): (
            'maldet-web-exploit-sqlinj-1047', 2, '5b7d05fb', False
        ),
        ('Linux Malware Detect', 'web.exploit.sqlinj.1048'): (
            'maldet-web-exploit-sqlinj-1048', 2, '4e339486', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1049'): (
            'maldet-web-generic-generic-1049', 2, 'f0d38dc2', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1050'): (
            'maldet-web-generic-generic-1050', 2, 'eb03ee9e', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1051'): (
            'maldet-web-generic-generic-1051', 2, '93df1324', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1052'): (
            'maldet-web-generic-generic-1052', 2, '56661c50', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1053'): (
            'maldet-web-generic-generic-1053', 2, 'dac20249', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1054'): (
            'maldet-web-generic-generic-1054', 2, '8a264abe', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1055'): (
            'maldet-web-generic-generic-1055', 2, '26b529dc', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1056'): (
            'maldet-web-generic-generic-1056', 2, 'e561afe1', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1057'): (
            'maldet-web-generic-generic-1057', 2, 'f65ad469', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1058'): (
            'maldet-web-generic-generic-1058', 2, '61036c70', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1059'): (
            'maldet-web-generic-generic-1059', 2, '660fd8d4', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1060'): (
            'maldet-web-generic-generic-1060', 2, '56a61a1f', False
        ),
        ('Linux Malware Detect', 'web.phishing.auction.1061'): (
            'maldet-web-phishing-auction-1061', 2, '18744172', False
        ),
        ('ScanForge Database Security', 'adult dating'): (
            'scanforge-spam-adult-dating', 2, 'cc5e0fc3', True
        ),
        ('ScanForge Database Security', 'adult videos'): (
            'scanforge-spam-adult-videos', 2, 'f1cdb2a9', True
        ),
        ('ScanForge Database Security', 'bet now'): (
            'scanforge-spam-bet-now', 2, '9aef0f67', True
        ),
        ('ScanForge Database Security', 'betting bonus'): (
            'scanforge-spam-betting-bonus', 2, '52d1cb2d', True
        ),
        ('ScanForge Database Security', 'betting site'): (
            'scanforge-spam-betting-site', 2, '2bbed4d9', True
        ),
        ('ScanForge Database Security', 'bitcoin casino'): (
            'scanforge-spam-bitcoin-casino', 2, '99c9407c', True
        ),
        ('ScanForge Database Security', 'buy backlinks'): (
            'scanforge-spam-buy-backlinks', 2, 'a2e9320a', True
        ),
        ('ScanForge Database Security', 'buy bitcoin online'): (
            'scanforge-spam-buy-bitcoin-online', 2, '62967b10', True
        ),
        ('ScanForge Database Security', 'casino bonus'): (
            'scanforge-spam-casino-bonus', 2, '3e193d22', True
        ),
        ('ScanForge Database Security', 'casino games'): (
            'scanforge-spam-casino-games', 2, '0654b90a', True
        ),
        ('ScanForge Database Security', 'cheap backlinks'): (
            'scanforge-spam-cheap-backlinks', 2, 'd8b0c73b', True
        ),
        ('ScanForge Database Security', 'cheap seo services'): (
            'scanforge-spam-cheap-seo-services', 2, 'd29b9a23', True
        ),
        ('ScanForge Database Security', 'claim bonus'): (
            'scanforge-spam-claim-bonus', 2, '97c20e6e', True
        ),
        ('ScanForge Database Security', 'crypto casino'): (
            'scanforge-spam-crypto-casino', 2, 'e8bd45ca', True
        ),
        ('ScanForge Database Security', 'crypto giveaway'): (
            'scanforge-spam-crypto-giveaway', 2, '286d3233', True
        ),
        ('ScanForge Database Security', 'free spins'): (
            'scanforge-spam-free-spins', 2, 'f80f457e', True
        ),
        ('ScanForge Database Security', 'gambling website'): (
            'scanforge-spam-gambling-website', 2, '2dc9ed00', True
        ),
        ('ScanForge Database Security', 'instant loan'): (
            'scanforge-spam-instant-loan', 2, 'a78766c5', True
        ),
        ('ScanForge Database Security', 'live casino'): (
            'scanforge-spam-live-casino', 2, '0cb6d692', True
        ),
        ('ScanForge Database Security', 'loader_function'): (
            'scanforge-loader-function', 2, '41e82405', False
        ),
        ('ScanForge Database Security', 'nulled_backdoor'): (
            'scanforge-nulled-backdoor', 2, 'b8ed7b1e', False
        ),
        ('ScanForge Database Security', 'online betting'): (
            'scanforge-spam-online-betting', 2, '457191b2', True
        ),
        ('ScanForge Database Security', 'online casino'): (
            'scanforge-spam-online-casino', 2, 'b3c8de6d', True
        ),
        ('ScanForge Database Security', 'payday loans'): (
            'scanforge-spam-payday-loans', 2, '5bd869b0', True
        ),
        ('ScanForge Database Security', 'pharmacy online'): (
            'scanforge-spam-pharmacy-online', 2, '83a7ce1c', True
        ),
        ('ScanForge Database Security', 'poker online'): (
            'scanforge-spam-poker-online', 2, 'ae48aea3', True
        ),
        ('ScanForge Database Security', 'porn videos'): (
            'scanforge-spam-porn-videos', 2, '11ddac35', True
        ),
        ('ScanForge Database Security', 'prescription drugs'): (
            'scanforge-spam-prescription-drugs', 2, '0050cf82', True
        ),
        ('ScanForge Database Security', 'quick loans online'): (
            'scanforge-spam-quick-loans-online', 2, 'e55c7cce', True
        ),
        ('ScanForge Database Security', 'sex dating'): (
            'scanforge-spam-sex-dating', 2, '5a78a234', True
        ),
        ('ScanForge Database Security', 'shell_c99'): (
            'scanforge-shell-c99', 2, '4b6d82ea', False
        ),
        ('ScanForge Database Security', 'shell_filesman'): (
            'scanforge-shell-filesman', 2, 'fd5ff21b', False
        ),
        ('ScanForge Database Security', 'shell_r57'): (
            'scanforge-shell-r57', 2, 'db41eac1', False
        ),
        ('ScanForge Database Security', 'sports betting'): (
            'scanforge-spam-sports-betting', 2, '40351534', True
        ),
        ('ScanForge Database Security', 'tracking_cookie'): (
            'scanforge-tracking-cookie', 2, '73a31374', False
        ),
        ('ScanForge Database Security', 'traffic_hijack'): (
            'scanforge-traffic-hijack', 2, '03705de8', False
        ),
        ('ScanForge Database Security', 'xxx videos'): (
            'scanforge-spam-xxx-videos', 2, 'a327d6eb', True
        ),
        ('Pressfence CLI', 'Base address on another site'): (
            'pressfence-base-address', 1, '4216c4b7', False
        ),
        ('Pressfence CLI', 'Characters decoded with XOR'): (
            'pressfence-xor-decoding', 2, '960a3f6d', False
        ),
        (
            'Pressfence CLI',
            'Code acting only on visitors from search engines'
        ): ('pressfence-search-engine-visitors-only', 2, '1ec57bcc', False),
        ('Pressfence CLI', 'Code run through javascript-obfuscator'): (
            'pressfence-javascript-obfuscator', 2, 'b56eab56', False
        ),
        ('Pressfence CLI', 'Code run through new Function()'): (
            'pressfence-new-function', 2, '06d85a49', True
        ),
        ('Pressfence CLI', 'Command copied to the clipboard'): (
            'pressfence-clipboard-command', 2, '06532e3f', False
        ),
        ('Pressfence CLI', 'Frame or object loaded from a data: URI'): (
            'pressfence-data-uri-frame', 2, '092b7206', False
        ),
        ('Pressfence CLI', 'Iframe hidden by other means'): (
            'pressfence-hidden-iframe', 1, '479a954e', False
        ),
        ('Pressfence CLI', 'Function called through a global variable'): (
            'pressfence-global-variable-call', 1, '5827022b', False
        ),
        ('Pressfence CLI', 'Function reached through constructor'): (
            'pressfence-constructor-call', 2, '71e681c9', False
        ),
        ('Pressfence CLI', 'Hidden or off-screen link'): (
            'pressfence-hidden-link', 2, 'deabe201', False
        ),
        (
            'Pressfence CLI',
            'Iframe styled with var() or a CSS math function such as calc()'
        ): ('pressfence-iframe-css-function', 1, 'a1bc2993', True),
        (
            'Pressfence CLI',
            'Links in an element hidden by size or opacity'
        ): ('pressfence-links-hidden-by-size', 2, '91287488', False),
        ('Pressfence CLI', 'Meta refresh to another site'): (
            'pressfence-meta-refresh', 2, 'cab48e82', False
        ),
        ('Pressfence CLI', 'NDSW or NDSJ injector'): (
            'pressfence-ndsw-injector', 2, '2e736c72', False
        ),
        (
            'Pressfence CLI',
            'Option named by 32 hex digits holding a base64-encoded '
            'serialized array'
        ): ('pressfence-hex-named-option', 2, '09daf481', False),
        (
            'Pressfence CLI',
            'Object or embed loaded from a domain that is not a trusted '
            'embed provider'
        ): ('pressfence-untrusted-object', 1, '9964228a', True),
        ('Pressfence CLI', 'Option named by hex digits holding base64'): (
            'pressfence-hex-named-base64', 1, 'a9d93014', False
        ),
        ('Pressfence CLI', 'PHP function name stored as a value'): (
            'pressfence-php-function-name', 2, '0e32963b', False
        ),
        ('Pressfence CLI', 'Property name assembled from string pieces'): (
            'pressfence-assembled-property-name', 2, '66eca029', False
        ),
        ('Pressfence CLI', 'Redirect to another site'): (
            'pressfence-redirect', 2, 'ab6b43a1', False
        ),
        ('Pressfence CLI', 'Remote module loaded by import'): (
            'pressfence-remote-import', 3, '7e0af021', False
        ),
        (
            'Pressfence CLI',
            'Request input and a command, file or function call in one value'
        ): ('pressfence-request-input-call', 1, 'f6ad276b', True),
        (
            'Pressfence CLI',
            'Script assembled from short hex-escaped strings'
        ): ('pressfence-hex-escaped-script', 2, 'dd6fd8de', False),
        (
            'Pressfence CLI',
            'Script element created by code and loaded from a domain '
            'that is not a trusted embed, analytics or consent '
            'provider'
        ): ('pressfence-script-loader', 3, 'ce45a49f', False),
        ('Pressfence CLI', 'Script loaded from a data: URI'): (
            'pressfence-data-uri-script', 2, '81d227d4', False
        ),
        ('Pressfence CLI', 'Script reading payment card fields'): (
            'pressfence-card-skimmer', 2, 'a982081f', False
        ),
        ('Pressfence CLI', 'Spam terms'): (
            'pressfence-spam-terms', 1, '981f34cf', True
        ),
        ('Pressfence CLI', 'Site address holding markup'): (
            'pressfence-site-address-markup', 2, '513888ad', False
        ),
        ('Pressfence CLI', 'Timer given a string of code'): (
            'pressfence-string-timer', 2, '82864fda', False
        ),
        ('Pressfence CLI', 'Unicode-escaped ASCII letters'): (
            'pressfence-unicode-escaped-letters', 2, '8a00ec01', False
        ),
        ('Pressfence CLI', 'WebSocket opened by stored code'): (
            'pressfence-websocket', 2, '447e7ba7', True
        ),
    }

# maldet signatures left out: exploit kits, shellcode and campaigns of 2009 to
# 2015, and malware that runs outside a browser - an npm install script, the
# ransom note left in index.html files, Windows Script Host email attachments.
MALDET_LEFT_OUT = (
        'web.exploit.eleonore.1043', 'js.inject.VisitorTracker.151',
        'js.exploit.shellcode', 'js.dropper.axios.xorkey.150',
        'web.ransom.sessionscribe.btc.dbwipe.1063',
        'js.downloader.email-phishing.149',
        'js.downloader.election-phishing.147'
    )


class Pattern:

    def __init__(
                self,
                source: str,
                name: str,
                severity: str,
                kind: str,
                value,
                exceptions: Optional[List[str]] = None,
                option_name: Optional[str] = None,
                upstream: Optional[str] = None,
                shown_text: bool = False
            ):
        """
        One thing to look for, before it is turned into a rule.

        @param source      Which collection the pattern comes from.
        @param name        What the pattern finds, as the collection words it.
        @param severity    FAILURE or WARNING.
        @param kind        'regex' (a PHP preg pattern with delimiters),
                           'text' (a case-insensitive substring), 'hex'
                           (maldet's hex bytes, * for any run of bytes) or
                           'bytes' (a list of strings, any of which matches,
                           case-sensitively).
        @param value       The pattern itself, in the form kind names.
        @param exceptions  PHP preg patterns whose match clears the finding.
        @param option_name A PHP preg pattern the row's option_name column must
                           match, for a pattern on settings, or None.
        @param upstream    The collection's own name for the pattern, which
                           finds its entry in RULE_REGISTRY together with
                           the source; None when that is the name.
        @param shown_text  True for a pattern looking for spam a visitor
                           reads, which db-scan also matches against the
                           text a browser shows.
        """
        self.source = source
        self.name = name
        self.severity = severity
        self.kind = kind
        self.value = value
        self.exceptions = exceptions or []
        self.option_name = option_name
        self.upstream = upstream if upstream is not None else name
        self.shown_text = shown_text
        # The regex before allow_comments() changed it, which drop_covered()
        # builds sample texts from: the comments' alternatives would use up
        # SAMPLE_LIMIT before the pattern's own alternatives are reached.
        self.uncommented: Optional[str] = None


def download(url: str) -> bytes:
    request = urllib.request.Request(
            url,
            headers={'User-Agent': 'pressfence-cli db-scan rules builder'}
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


def rewrite(value: str, published: str, own: str, source: str) -> str:
    """
    Replaces a collection's pattern with this tool's version of it, which
    also matches the spellings browsers and PHP read the same way.

    @param value     The pattern as the collection now publishes it.
    @param published The pattern own was written from.
    @param own       This tool's version.
    @param source    The collection, named in the error.
    @return own; the build stops when the collection has changed the
            pattern since own was written from it.
    """
    if value != published:
        raise RuntimeError(f'{source} changed its pattern {published}')
    return own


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
        # PHP functions the snippets of code-snippet plugins call too.
        severity = WARNING if text in ('shell_exec(', 'passthru(') \
            else FAILURE
        if text == 'passthru(':
            # As a substring it also matches fpassthru(, which reads a file.
            patterns.append(Pattern(
                    'ScanForge Database Security', signature['id'], severity,
                    'regex', r'/\bpassthru\(/i'
                ))
            continue
        patterns.append(Pattern(
                'ScanForge Database Security', signature['id'], severity,
                'text', text
            ))
    for category, phrases in data['spam'].items():
        for phrase in phrases:
            # Starting at a word: as a substring, "bet now" is in "alphabet
            # now". The end stays open, so "online casinos" still matches.
            # A browser shows any run of spaces and line breaks between the
            # words as one space.
            words = r'\s+'.join(re.escape(word) for word in phrase.split())
            patterns.append(Pattern(
                    'ScanForge Database Security', f'{category} spam',
                    WARNING, 'regex', rf'/\b{words}/i', upstream=phrase,
                    shown_text=True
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
        if name == 'db_script_remote_tld':
            # Scripts from a few cheap top-level domains, every one of which
            # IsHacked's rule for scripts from an untrusted domain reports.
            continue
        value = php_string(literal)
        if name == 'db_hidden_iframe':
            # Without a word boundary, marginwidth="0" in WordPress's own
            # embed iframes counts as a zero width.
            value = value.replace('|width', r'|\bwidth') \
                .replace('|height', r'|\bheight')
        if name == 'db_script_obfuscated':
            # A browser reads <!-- at the start of script code as a comment
            # to the end of the line, and allows spaces around a dot. Every
            # function but eval is also called by a string in backticks, as
            # tagged_call() explains; eval given that string's array returns
            # it without running anything.
            value = rewrite(
                    value,
                    r'/<script\b[^>]*>\s*(?:eval|String\.fromCharCode|'
                    r'unescape|atob)\s*\(/i',
                    r'/<script\b[^>]*>\s*(?:<!--[^\n]*\n\s*)?(?:(?:eval|'
                    r'String\s*\.\s*fromCharCode|unescape|atob)\s*\(|(?:'
                    r'String\s*\.\s*fromCharCode|unescape|atob)\s*`)/i',
                    'Deep Malware Cleaner'
                )
        if name == 'db_js_eval_decoded':
            # The decoding function called by a string in backticks too.
            value = rewrite(
                    value,
                    r'/\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)'
                    r'\s*\(/i',
                    r'/\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)'
                    r'\s*(?:\(|`)/i',
                    'Deep Malware Cleaner'
                )
        patterns.append(Pattern(
                'Deep Malware Cleaner', name, FAILURE, 'regex', value
            ))
    return require(patterns, 'Deep Malware Cleaner')


# The event handlers a browser runs with no action of the visitor's, given
# markup that sets the event off, each seen running in Chromium, Firefox or
# WebKit: on the page, or when the visitor leaves it or loads it again.
RUN_BY_THEMSELVES = '|'.join([
        'onerror', 'onload', 'onloadstart', 'onloadedmetadata', 'onloadeddata',
        'oncanplay', 'oncanplaythrough', 'ondurationchange', 'onprogress',
        'onsuspend', 'onplay', 'onplaying', 'ontimeupdate', 'onended',
        'ontoggle', 'onfocus', 'onfocusin', 'onanimationstart',
        'onanimationend', 'onanimationiteration', 'onwebkitanimationstart',
        'onwebkitanimationend', 'onwebkitanimationiteration',
        'ontransitionrun', 'ontransitionstart', 'ontransitionend',
        'onwebkittransitionend', 'onpageshow',
        'oncontentvisibilityautostatechange', 'onselectionchange', 'onbegin',
        'onend', 'onrepeat', 'oncuechange', 'onscrollsnapchange',
        'onpagereveal', 'onpagehide', 'onunload', 'onbeforeunload'
    ])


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
            if php_string(name) == 'JavaScript Redirect':
                # Own rule "Redirect to another site" matches the same code
                # and leaves out redirects to the site itself.
                continue
            severity = WARNING if level in ('low', 'medium') else FAILURE
            if php_string(name) == 'Suspicious Hex Encoding':
                # Escaped bytes, such as UTF-8 letters in a JavaScript string.
                severity = WARNING
            value = php_string(literal)
            if php_string(name) == 'JavaScript URI XSS':
                # An unquoted address is reported too, and one quoted with
                # \" in JSON. javascript:void(0), javascript:void(0); and
                # javascript:; are links that do nothing and leave the work
                # to an onclick handler, when they are the whole value: up to
                # the value's own closing quote, or the end of an unquoted
                # one, with nothing but spaces after them. Those spaces are
                # written [\s], which allow_comments() leaves as it is: a
                # browser decodes %0a in the address to a line break, which
                # ends a // comment that the stored text runs to its end.
                nothing = r'(?:void[\s]*[(][\s]*0[\s]*[)][\s]*;?|;)[\s]*'
                value = rewrite(
                        value,
                        r'''/(?:href|src)\s*=\s*['"]\s*javascript:/i''',
                        r'/(?:href|src)\s*=\s*(?:\\?"\s*javascript:(?!'
                        + nothing + r'\\?")|\\?' + "'" + r'\s*javascript:(?!'
                        + nothing + r'\\?' + "')|javascript:(?!" + nothing
                        + r'(?:[\s>]|$)))/i',
                        'Guardian Gaze'
                    )
            if php_string(name) == 'Inline Event XSS':
                # Every handler of RUN_BY_THEMSELVES, not only onerror and
                # onload, found by reading the tag's attributes as a browser
                # does: after a slash, as in <svg/onload=...>, or right after
                # another attribute's closing quote, and with a quoted value
                # running to its own closing quote, whatever quotes the code
                # holds, or unquoted. A handler whose whole value is one of
                # the documented ways of loading a stylesheet late is not
                # reported: this.onload=null;this.rel='stylesheet' on a
                # preload link, or this.media='all' on a print-media one.
                handler = '(?:' + RUN_BY_THEMSELVES + ')'
                late_stylesheet = (
                        r'(?:this\.onload\s*=\s*null\s*;\s*)?this\.(?:rel\s*='
                        r'\s*\\?{inner}stylesheet\\?{inner}|media\s*=\s*'
                        r'\\?{inner}[a-z, ]+\\?{inner})\s*;?\s*\\?{outer}'
                    )
                value = rewrite(
                        value,
                        r'''/<[^>]+\s+(?:onerror|onload)\s*=\s*['"][^'"]{3,}'''
                        r'''['"][^>]*>/i''',
                        r'/<[a-z][^\s\/>]*(?:'
                        + _attribute('(?!' + handler + '{end})') + r')*[\s\/]*'
                        + handler + f'(?!{_NAME_CHAR})' + r'\s*=\s*(?:\\?"(?!'
                        + late_stylesheet.format(inner="'", outer='"')
                        + r')[^"]{3,}"|\\?' + "'(?!"
                        + late_stylesheet.format(inner='"', outer="'")
                        + r""")[^']{3,}'|[^\s>"'\\][^\s>]{2,})/i""",
                        'Guardian Gaze'
                    )
            if php_string(name) == 'Hidden Iframe':
                # A zero size needs no unit in CSS, and any unit gives zero:
                # width:0, width:0em, its number written in any way CSS
                # reads one, with a sign, a leading dot or an exponent:
                # +0px, .0px, 0e0px. In px, any size up to 1px: 1px, 0.5px,
                # 1e0px, 5e-1px. min-width:0, line-height:0 and the like
                # hide nothing.
                size = r'(?:[+-]?(?:0+(?:\.0*)?|\.0+)(?:e[+-]?\d+)?' \
                    r'(?:[a-z]{1,4}|%)?|\+?(?:(?:0*\.\d+|1(?:\.0*)?)' \
                    r'(?:e[+-]?0+)?|(?:\d?\.\d+|\d)e-0*[1-9]\d*)px)(?![\w.%])'
                value = rewrite(
                        value,
                        r'''/<iframe[^>]*(?:display\s*:\s*none|'''
                        r'''visibility\s*:\s*hidden|width\s*:\s*[01]px|'''
                        r'''height\s*:\s*[01]px)/i''',
                        r'''/<iframe[^>]*(?:display\s*:\s*none|'''
                        r'''visibility\s*:\s*hidden|(?<![\w-])(?:max-)?'''
                        r'''width\s*:\s*''' + size
                        + r'''|(?<![\w-])(?:max-)?height\s*:\s*''' + size
                        + ')/i',
                        'Guardian Gaze'
                    )
            if php_string(name) == 'SEO Spam':
                # A browser shows any run of spaces and line breaks between
                # the words as one space.
                value = rewrite(
                        value,
                        r'/\b(?:viagra|cialis|payday loan|casino online|'
                        r'cheap pills)\b/i',
                        r'/\b(?:viagra|cialis|payday\s+loan|casino\s+online|'
                        r'cheap\s+pills)\b/i',
                        'Guardian Gaze'
                    )
            if php_string(name) == 'Obfuscated Character Payload':
                # PHP reads an integer written in hexadecimal, octal or
                # binary too, as in chr(0x73), chr(0163) and chr(0o163).
                value = rewrite(
                        value, r'/(?:chr\s*\(\s*\d+\s*\)\s*\.?\s*){5,}/i',
                        r'/(?:chr\s*\(\s*(?:0x[0-9a-f_]+|0b[01_]+|0o?[0-7_]+|'
                        r'[1-9][0-9_]*|0)\s*\)\s*\.?\s*){5,}/i',
                        'Guardian Gaze'
                    )
            if php_string(name) == 'Suspicious Hex Encoding':
                # PHP and JavaScript read octal escapes in a string too, as
                # "\163\171\163\164\145\155" for "system".
                value = rewrite(
                        value, r'/(?:\\x[0-9a-fA-F]{2}){6,}/',
                        r'/(?:\\x[0-9a-fA-F]{2}|\\[0-7]{2,3}){6,}/',
                        'Guardian Gaze'
                    )
            patterns.append(Pattern(
                    'Guardian Gaze', php_string(name), severity, 'regex',
                    value, shown_text=php_string(name) == 'SEO Spam'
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
        if value.lower() == '<noscript':
            # The fallback of every tracking pixel and lazy-loaded image.
            continue
        if value == r'/[^\w]eval\s*\(/i':
            # Kvnbbg's \beval\s*\( matches every eval( it does, and also one
            # that opens a value.
            continue
        if value == '/YW55cmVzdWx0cy5uZXQ=/i':
            # Base64 of "anyresults.net", the domain of one old search
            # engine redirect hack.
            continue
        # The descriptions end in links to write-ups, e.g. <a ...>[1]</a>.
        description = re.sub(
                r'\s*<a\b.*', '', php_string(description), flags=re.S
            )
        if description in (
                    'YAHG Googlerank.info exploit code',
                    'Possible Ekibastos attack',
                    'Symptom of the "Pharma Hack"',
                    'Possible "Gumblar" JavaScript attack'
                ):
            # Markers of single attacks of 2008 to 2011.
            continue
        if description == 'Possible output of restricted variables':
            # As published, "print" also starts inside words such as
            # "footprint", and the match may run across the whole value.
            # print_r(), var_dump(), printf() and the message of die() or
            # exit print a value too.
            value = r'/(?:\b(?:echo|print|print_r|printf|vprintf|var_dump|' \
                r'var_export|die|exit)\b|<\?=)[^;]{0,200}?' \
                r'(?:\$GLOBALS|\$_SERVER|\$_GET|\$_REQUEST|\$_POST)/i'
        if description == 'Possible database table deletion':
            # As published, "drop" may be any later text in any case, such
            # as class="dropdown" after a $wpdb-> call. PHP allows a space
            # before ->.
            value = r'/(?:\$wpdb\s*->|mysql_)[^;]{0,300}?\bDROP\s+TABLE\b/i'
        severity = FAILURE if level == 'severe' else WARNING
        if value in (
                    '/uname -a/i', 'eval(',
                    r'/base64_decode\s*\(/i', '/str_rot13/i', '/uudecode/i'
                ):
            # Functions and a command that legitimate code and articles
            # about PHP or security name too.
            severity = WARNING
        if value == '/uname -a/i':
            # A shell reads any run of spaces between the words as one.
            value = r'/uname\s+-a/i'
        patterns.append(Pattern(
                'Exploit Scanner', description, severity,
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
        if name == 'iframe_injection':
            # Guardian Gaze's "Hidden Iframe" matches every iframe it does.
            continue
        value = php_string(literal)
        if name == 'dangerous_exec':
            # system( is mostly English text, e.g. "source system(s)".
            value = value.replace('|system|', '|')
        if name == 'document_write':
            # JavaScript allows spaces around a dot, and calls the function
            # with a string in backticks too; writeln() writes as write()
            # does.
            value = rewrite(
                    value, r'/\bdocument\.write\s*\(/i',
                    r'/\bdocument\s*\.\s*write(?:ln)?\s*\(|'
                    + tagged_call(r'document\s*\.\s*write(?:ln)?') + '/i',
                    'Kvnbbg/wp-malware-scanner'
                )
        if name == 'eval_usage':
            # JavaScript's eval is a value, which code calls without eval(
            # appearing: (0, eval)(code) and (eval)(code) call it,
            # .then(eval) and setTimeout(eval, 0, code) have a function
            # call it, f = eval keeps it, eval.call(null, code) and
            # [eval][0](code) reach it.
            held = r'(?:[\w$]+\s*\.\s*)*eval\s*'
            value = rewrite(
                    value, r'/\beval\s*\(/i',
                    r'/\beval\s*\(|\(\s*(?:[^()]{0,40},\s*)?' + held
                    + r'\)\s*\(|[\w$\])]\(\s*' + held + r'[,)]|(?<![=!<>])=\s*'
                    + held + r'[;,)}\n]|\beval\s*\.\s*(?:call|apply|bind)'
                    r'\s*\(|\[\s*' + held + r'\]\s*\[/i',
                    'Kvnbbg/wp-malware-scanner'
                )
        exceptions = [
                php_string(exception) for exception
                in re.findall(SINGLE_QUOTED, exceptions)
            ]
        if name == 'remote_code_loader':
            # A download from WordPress's own update server is passed over
            # where its address starts, by a check of the address's host: an
            # exception matched against the whole text would also pass over
            # https://api.wordpress.org.other.example/ or an address holding
            # api.wordpress.org in its query.
            if exceptions != [r'/api\.wordpress\.org/i']:
                raise RuntimeError(
                        'Kvnbbg/wp-malware-scanner changed the exceptions of '
                        'remote_code_loader'
                    )
            exceptions = []
            value = rewrite(
                    value,
                    r'''/\b(?:file_get_contents|curl_exec|wp_remote_get)\s*'''
                    r'''\(\s*['"]https?:\/\/[^'"]+['"]\s*\)/i''',
                    r'''/\b(?:file_get_contents|curl_exec|wp_remote_get)\s*'''
                    r'''\(\s*['"]https?:\/\/(?!api\.wordpress\.org(?::\d+)?'''
                    r'''[\/'"?#])[^'"]+['"]\s*\)/i''',
                    'Kvnbbg/wp-malware-scanner'
                )
        severity = WARNING if level in ('Low', 'Medium') else FAILURE
        if name in (
                    'eval_usage', 'base64_decode', 'obfuscated_php_chain',
                    'dangerous_exec', 'remote_code_loader'
                ):
            # PHP functions the snippets of code-snippet plugins call too.
            severity = WARNING
        patterns.append(Pattern(
                'Kvnbbg/wp-malware-scanner', php_string(description),
                severity, 'regex', value,
                exceptions=exceptions,
                upstream=name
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
        ] + EMBED_PLAYER_HOSTS
    settings_checks = re.findall(
            rf"preg_match\(\s*({SINGLE_QUOTED})",
            block(code, 'function option_injections', 'return $out;')
        )
    if len(settings_checks) < 2 or len(script_hosts) <= \
            len(ANALYTICS_CONSENT_HOSTS):
        raise RuntimeError('No patterns found in IsHacked')
    script_hosts = [host for host in script_hosts
                    if host not in UNTRUSTED_HOSTS]
    # eval( on its own is left to Exploit Scanner's rule, a warning.
    # JavaScript allows spaces around a dot, and calls atob with a string in
    # backticks too.
    obfuscated = rewrite(
            php_string(settings_checks[1]),
            r'/String\.fromCharCode|document\.write\s*\(\s*(?:unescape|atob)'
            r'|\batob\s*\(|eval\s*\(/i',
            r'/String\s*\.\s*fromCharCode|document\s*\.\s*write\s*\(\s*'
            r'(?:unescape|atob)|\batob\s*\(|' + tagged_call('atob') + '/i',
            'IsHacked'
        )
    flash = r'application/(?:x-shockwave-flash|futuresplash)'
    frame_hosts = [host for host in frame_hosts
                   if host not in UNTRUSTED_HOSTS
                   and host not in UNTRUSTED_FRAME_HOSTS]
    # A src may sit in JSON (Elementor, oEmbed caches), where quotes and
    # slashes are escaped with a backslash.
    unknown_source = r'/<{tag}\b[^>]*?\bsrc\s*=\s*\\?["\']?' \
        r'(?:https?:)?\\?/\\?/(?!(?:{hosts})' + HOST_END + '{paths})/i'
    # Each trusted address, its slashes possibly escaped like the src's,
    # then the paths below it if they are trusted, then a query, a fragment
    # or the closing quote.
    frame_paths = ''.join(
            '|' + re.escape(path).replace('/', r'\\?/')
            + (r'(?:\\?/[\w-]*)*' if below else '')
            + r'''(?:[?#]|\\?["'])'''
            for path, below in TRUSTED_FRAME_PATHS
        )
    return [
            Pattern(
                'IsHacked', 'PHP or encoded code stored in the database',
                FAILURE, 'regex', php_string(settings_checks[0])
            ),
            Pattern(
                'IsHacked', 'Obfuscated script', FAILURE, 'regex', obfuscated
            ),
            # A script inside an SVG image loads the address in its href or
            # xlink:href.
            Pattern(
                'IsHacked', 'Script loaded from a domain that is not a '
                'trusted embed, analytics or consent provider', WARNING,
                'regex', unknown_source.replace(
                    r'\bsrc', r'\b(?:src|href)'
                ).format(
                    tag='script', hosts=host_alternatives(script_hosts),
                    paths=''
                )
            ),
            Pattern(
                'IsHacked', 'Iframe loaded from a domain that is not a '
                'trusted embed provider', WARNING, 'regex',
                unknown_source.format(
                    tag='iframe', hosts=host_alternatives(frame_hosts),
                    paths=frame_paths
                )
            ),
            # Chromium and WebKit show a page an object's data or an embed's
            # src names as they show an iframe's. One whose first type is
            # Flash's loads nothing, as no browser runs Flash.
            Pattern(
                'Pressfence CLI', 'Object or embed loaded from a domain that '
                'is not a trusted embed provider', WARNING, 'regex',
                unknown_source.replace(r'\bsrc', r'\b(?:src|data)').format(
                    tag='(?:object|embed)',
                    hosts=host_alternatives(frame_hosts), paths=frame_paths
                ).replace(r'<(?:object|embed)\b', r'<(?:object|embed)\b(?!'
                          + _first_attribute('type', '(?:' + _quoted(flash)
                                             + '|' + flash + r'(?![^\s>]))')
                          + ')', 1)
            ),
            Pattern(
                'IsHacked', 'Inline script', WARNING, 'regex', INLINE_SCRIPT
            ),
        ], script_hosts


def own_patterns(script_hosts: List[str]) -> List[Pattern]:
    """
    Patterns for injections the collections above miss, written for this
    tool and measured against js-malicious-dataset's injected scripts and
    the code Sucuri's blog shows stored in WordPress databases.

    @param script_hosts Hosts whose scripts the IsHacked rules allow.
    """
    # An absolute address on a host other than the ones named, such as
    # https://other.example/ or, in JSON, https:\/\/other.example\/.
    other_address = r'''(?:https?:)?\\?/\\?/(?!(?:{hosts})''' + HOST_END + ')'
    # An address in a JavaScript string, written as the code spells what a
    # browser reads as the address: before loading it, the browser removes
    # spaces and control characters at its start, and tabs and line breaks
    # anywhere, which the code may write as escapes such as \t, or end a line
    # inside the string with a backslash; it reads a backslash, written \\,
    # as a slash, and any run of slashes after http: or https:, or of two or
    # more at the start, as the // before the host.
    js_removed = r'(?:[\t\n\r]|\\[tnr]|\\\r?\n)*'
    js_lead = r'(?:[\x00-\x20]|\\[tnrvfb0]|\\\r?\n)*'
    js_slash = r'(?:(?:\\?/|\\\\)' + js_removed + ')'
    js_scheme = js_removed.join('http') + js_removed + '(?:s' + js_removed \
        + ')?:' + js_removed
    # Up to the host: http: or https: with any run of slashes, or none if a
    # host follows at once, or a run of two or more slashes.
    js_to_host = r'''\\?["'`]''' + js_lead + '(?:' + js_scheme + '(?:' \
        + js_slash + r'''+|(?=[\w%\[.-]))|''' + js_slash + '{2,})(?!' \
        + js_removed + js_slash + ')'
    # The text of a scheme, such as javascript: or data:, with the characters
    # a browser removes allowed between its letters.
    js_any_scheme = '[a-z](?:' + js_removed + r'[a-z0-9+.\-])*' + js_removed \
        + ':'

    def other_host(hosts: str) -> str:
        """
        @param hosts Alternatives of the hosts allowed, as a regular
                     expression.
        @return An absolute address in a JavaScript string, quoted with ",
                ' or `, on any other host.
        """
        return js_to_host + '(?!' + js_removed + '(?:' + hosts + ')' \
            + HOST_END + ')'

    site_other_host = other_host(SITE_HOSTS_PLACEHOLDER)
    # A position far off the screen: 100 or more of any length unit.
    off_screen = r'''(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|r?em|''' \
        r'''pt|pc|cm|mm|in|v(?:w|h|min|max)|ch|ex)'''
    # What a PHP script reads from the request, each written out whole, so
    # that the prefilter passes over a value holding none of them: the
    # superglobals, also reached as ${'_GET'} and $GLOBALS['_GET'], the
    # request headers, the address and login as $_SERVER holds them,
    # filter_input(), and the request's body.
    request_input = '|'.join(
            rf'''\$_{name}\b|\$\{{\s*\\?["']_{name}\\?["']\s*\}}|'''
            rf'''\$GLOBALS\s*\[\s*\\?["']_{name}\\?["']'''
            for name in ('GET', 'POST', 'REQUEST', 'COOKIE', 'FILES')
        ) + r'''|\$_SERVER\s*\[\s*\\?["'](?:HTTP_|(?:QUERY_STRING|''' \
        r'''REQUEST_URI|PATH_INFO|ORIG_PATH_INFO|PHP_SELF|PHP_AUTH_USER|''' \
        r'''PHP_AUTH_PW)\b)|\b(?:getallheaders|apache_request_headers)''' \
        r'''\s*\(\s*\)|\bfilter_input(?:_array)?\s*\(\s*INPUT_(?:GET|POST|''' \
        r'''COOKIE|SERVER)\b|php://input'''
    # Running a command, loading or writing a file, and calling a function
    # whose name is a value: a variable, an array element or a string. A
    # command also runs as a string in backticks, which PHP's backtick
    # operator runs, and as a function name that array_map() and the like
    # call. An uploaded file is also saved by copy($_FILES[…]…).
    dangerous_call = r'''\bcopy\s*\((?=\s*\$_FILES\b)|''' \
        r'''\b(?:system|exec|shell_exec|passthru|proc_open|fwrite|fputs|''' \
        r'''popen|pcntl_exec|file_put_contents|move_uploaded_file|''' \
        r'''call_user_func(?:_array)?)\s*\(|\b(?:include|require)''' \
        r'''(?:_once)?\s*(?=[(\$'"])|\$\w+(?:\s*\[[^\]\n]*\])*\s*\(|''' \
        r'''(?:[=(,]|\becho|\bprint|\breturn)\s*`(?=[^`]*?\$(?!\{)\w)|''' \
        r'''\b(?:array_map|array_filter|array_walk(?:_recursive)?|''' \
        r'''array_reduce|u[ak]?sort|register_shutdown_function|''' \
        r'''register_tick_function|forward_static_call(?:_array)?|''' \
        r'''iterator_apply|ob_start|set_error_handler|''' \
        r'''set_exception_handler|spl_autoload_register|''' \
        r'''preg_replace_callback(?:_array)?)\s*\([^;]{0,200}?\\?["']''' \
        r'''(?:system|exec|shell_exec|passthru|proc_open|popen|''' \
        r'''pcntl_exec|assert|file_put_contents)\\?["']'''
    # The name of a search engine or social network, ending in its domain's
    # dot, escaped in a regular expression or not, in a | between
    # alternatives or in a quote.
    search_engine = r'''(?:google|bing|yahoo|yandex|facebook|instagram)''' \
        r'''(?:\\?\.|\||\\?["'`])'''
    # A command a fake captcha has the visitor run, and the call copying a
    # text field's selected text to the clipboard.
    clipboard_command = r'''(?:powershell|mshta|cmd(?:\.exe)?\s+\/c|''' \
        r'''\bcurl\s|\bwget\s|bash\s+-c|\biex\b|invoke-)'''
    copy_command = r'''\bexecCommand\s*\(\s*\\?["'`]copy\\?["'`]'''
    # Zero, written as 0, 0.0 or .0, with a sign or an exponent, with or
    # without a unit.
    zero = r'(?:[+-]?(?:0+(?:\.0*)?|\.0+)(?:e[+-]?\d+)?)(?![.\d])'
    # CSS that leaves an element on the page and shows nothing of it: a
    # position far off the screen, also by translate(), visibility:collapse,
    # a scale of 0, or a clip to nothing, as clip-path:inset(50%) and
    # clip:rect(0,0,0,0) are.
    gone = r'''visibility\s*:\s*collapse|''' + off_screen \
        + r'''|translate(?:[xy]|3d)?\(\s*(?:[^,)]*,\s*)?-\d{3,}(?:px|r?em|''' \
        r'''pt|pc|cm|mm|in|v(?:w|h|min|max)|ch|ex)|\bscale(?:[xy]|3d)?\(''' \
        r'''\s*''' + zero + r'''|\bscale\s*:\s*''' + zero \
        + r'''|clip-path\s*:\s*(?:inset\(\s*(?:[5-9]\d|[1-9]\d{2,})''' \
        r'''(?:\.\d*)?%|circle\(\s*''' + zero + r''')|\bclip\s*:\s*rect\(''' \
        r'''\s*(?:[01](?:px)?\s*,?\s*){4}\)'''
    hiding = r'''display\s*:\s*none|visibility\s*:\s*hidden|''' + gone
    # A width or height of one pixel or less, in an attribute.
    one_pixel = r'''\\?["']?(?:0*1(?:\.0*)?|0*\.\d+)(?:px)?\\?["']?''' \
        r'''(?![^\s>])'''
    # An iframe, but for one of WordPress's embeds, which WordPress hides
    # until its page has loaded.
    iframe = r'<iframe\b(?!' + WORDPRESS_EMBED + ')'

    def hidden_by_class(
                target: str,
                css: str,
                suffix: str = '',
                inner: Optional[str] = None
            ) -> str:
        """
        @param target The start of the element's opening tag, such as <a\\b.
        @param css    The declarations that hide an element.
        @param suffix Ends the names of the groups, for a second use of the
                      rule's alternatives in one pattern.
        @param inner  The start of the element's opening tag where it is
                      inside the element carrying the class or ID; None for
                      target.
        @return The element, or an element up to three opening tags before
                it, carrying a class or ID that a <style> element's rule
                hides, within 2,000 characters before or after it, as in
                <style>.q{display:none}</style><a class="q" href="…">.
        """
        inner = target if inner is None else inner
        declarations = r'''\s*(?:,[^{}<]*)?\{[^}<]*?(?:''' + css + ')'
        parts = []
        for kind, mark in (('class', r'\.'), ('id', '#')):

            def carried(name: str) -> str:
                if kind == 'class':
                    return r'''\bclass\s*=\s*\\?["']?(?:[^"'>]*?\s)?''' \
                        + name + r'(?![\w-])'
                return r'''\bid\s*=\s*\\?["']?''' + name + r'(?![\w-])'

            style = r'<style\b[^>]*>[^<]*?' + mark
            between = r'[^>]*>\s*(?:<[^/>][^>]*>\s*){0,3}'
            hidden = f'(?P={kind}_hidden{suffix})'
            parts += [
                    style + rf'(?P<{kind}_hidden{suffix}>[\w-]+)'
                    + declarations + r'[\s\S]{0,2000}?(?:' + target
                    + '[^>]*?' + carried(hidden) + r'|<[a-z][^\s/>]*[^>]*?'
                    + carried(hidden) + between + inner + ')',
                    target + '[^>]*?'
                    + carried(rf'(?P<{kind}_own{suffix}>[\w-]+)')
                    + r'[\s\S]{0,2000}?' + style + f'(?P={kind}_own{suffix})'
                    + r'(?![\w-])' + declarations,
                    r'<[a-z][^\s/>]*[^>]*?'
                    + carried(rf'(?P<{kind}_around{suffix}>[\w-]+)')
                    + between + inner + r'[\s\S]{0,2000}?' + style
                    + f'(?P={kind}_around{suffix})' + r'(?![\w-])'
                    + declarations
                ]
        return '|'.join(parts)

    # A link hidden by its own style, hidden attribute or class whose first
    # href a browser reads as a fragment of the page itself, such as
    # Elementor's popup trigger <a href="#elementor-action…"
    # style="opacity: 0"></a>, goes nowhere, and a search engine counts no
    # link in it: it is not reported. A browser drops spaces and control
    # characters before the #, but no other character, and reads the first
    # href of a tag; in an SVG image's link href wins over xlink:href. The
    # link has to close before any other link starts, as in SVG a link
    # inside it is hidden with it; in JSON its closing tag is <\\/a>. An
    # entity such as &#35; is read as it is stored, and a link inside a
    # hidden element is reported whatever its address, so that a link to a
    # fragment cannot hide the links after it.
    # A <base href> on another site makes #x an address there: the link is
    # reported when a <base> follows it in the value, and by the rule's
    # second alternatives after one.
    same_page = _first_attribute('href', r'''(?:\\?["'])?[\x00-\x20]*#''')
    link_elsewhere = r'<a\b(?!' + same_page \
        + r'(?![\s\S]*<base\b)[^>]*>(?:(?!<\\?/?a\b)[\s\S])*<\\?/a\b)'

    def leaving_out_fragments(forms: Callable[[str, str], str]) -> str:
        """
        @param forms Gives a link rule's alternatives from the start of the
                     tag of a link hidden by its own properties, and a suffix
                     for the names of the alternatives' groups.
        @return The alternatives with a link to a fragment of the page left
                out where the link hides itself, unless a <base href> stands
                before it in the value.
        """
        return forms(link_elsewhere, '') + r'|<base\b' \
            + _has_attribute('href') + r'[\s\S]*?(?:' \
            + forms(r'<a\b', '_based') + ')'

    def hidden_link(link: str, suffix: str) -> str:
        """
        @param link   The start of the tag of a link hidden by its own
                      properties that the rule reports.
        @param suffix Ends the names of the groups hidden_by_class() adds.
        @return A link hidden by its style or the hidden attribute, or inside
                an element hidden so, or by a class or ID a <style> element
                in the same value hides.
        """
        return link + r'''[^>]*\bstyle\s*=\s*\\?["'][^"'>]*(?:''' + hiding \
            + r''')|\bstyle\s*=\s*\\?["'][^"'>]*(?:''' + hiding \
            + r''')[^>]*>\s*(?:<[^>]+>\s*){0,3}<a\b|''' + link \
            + _has_attribute('hidden') + r'|<[a-z][^\s/>]*' \
            + _has_attribute('hidden') \
            + r'[^>]*>\s*(?:<[^/>][^>]*>\s*){0,3}<a\b|' \
            + hidden_by_class(link, hiding + r'''|(?:font-size|opacity)'''
                              r'''\s*:\s*''' + zero, suffix, r'<a\b')

    def link_hidden_by_size(link: str, _suffix: str) -> str:
        """
        @param link    The start of the tag of a link hidden by its own
                       properties that the rule reports.
        @param _suffix Unused: the rule has no named groups.
        @return A link in an element whose font size or opacity is 0, or
                whose height or width is 0 with its overflow hidden, or a
                link whose own font size or opacity is 0.
        """
        return r'''\bstyle\s*=\s*\\?["'](?:[^"'>]*(?:font-size|opacity)''' \
            r'''\s*:\s*''' + zero + r'''|(?=[^"'>]*overflow(?:-y)?\s*:''' \
            r'''\s*(?:hidden|clip))[^"'>]*(?<![\w-])(?:max-)?height\s*:''' \
            r'''\s*''' + zero + r'''|(?=[^"'>]*overflow(?:-x)?\s*:\s*''' \
            r'''(?:hidden|clip))[^"'>]*(?<![\w-])(?:max-)?width\s*:''' \
            r'''\s*''' + zero + r''')[^>]*>\s*(?:<[^>]+>\s*){0,3}<a\b|''' \
            + link + r'''[^>]*\bstyle\s*=\s*\\?["'][^"'>]*(?:font-size|''' \
            r'''opacity)\s*:\s*''' + zero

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
                'Pressfence CLI', 'Script assembled from short '
                'hex-escaped strings', FAILURE, 'regex',
                r"""/(?:["'`](?:\\x[0-9a-f]{2}){1,12}["'`]\s*[;+,)]"""
                r"""[^"'`\\]{0,40}){12}/i"""
            ),
            Pattern(
                'Pressfence CLI', 'Code run through '
                'javascript-obfuscator', FAILURE, 'regex',
                r'/\b_0x[0-9a-f]{4,6}\b(?:[^_]{0,100}\b_0x[0-9a-f]{4,6}\b)'
                r'{19}/i'
            ),
            # base64 of a serialized array starts with YTo, from "a:".
            Pattern(
                'Pressfence CLI', 'Option named by 32 hex digits holding '
                'a base64-encoded serialized array', FAILURE, 'regex',
                r'/^YTo/', option_name=r'/^[0-9a-f]{32}$/i'
            ),
            # Malware computes the name of the option it reads back from the
            # site, as md5(sha1($_SERVER['HTTP_HOST'])) or the first 12 hex
            # digits of an md5(), so that no fixed name appears in its code.
            Pattern(
                'Pressfence CLI', 'Option named by hex digits holding base64',
                WARNING, 'regex',
                r'/^[A-Za-z0-9+\/]{40,}(?:\r?\n[A-Za-z0-9+\/]+)*={0,2}\s*$/',
                option_name=r'/^[0-9a-f]{8,64}$/i'
            ),
            # A whole value, or a string in a serialized array.
            Pattern(
                'Pressfence CLI', 'PHP function name stored as a value',
                FAILURE, 'regex',
                r'/^\s*(?:' + '|'.join(functions) + r')\s*$|"(?:'
                + '|'.join(functions) + r')";/i'
            ),
            # A size these functions compute can be 0, as calc(100% - 100%)
            # is, and so can var() with a custom property set in the same
            # style, as --a:0px;width:var(--a), which no regular expression
            # can tell from a visible size. sign() and the functions giving
            # a number, such as sin(), make no size on their own.
            Pattern(
                'Pressfence CLI',
                'Iframe styled with var() or a CSS math function such as '
                'calc()', WARNING, 'regex',
                r'''/<iframe\b[^>]*\bstyle\s*=\s*\\?["'][^"'>]*(?<![\w-])'''
                r'''(?:-webkit-|-moz-)?(?:calc|min|max|clamp|round|mod|rem|'''
                r'''abs|hypot|var)\(/i'''
            ),
            # A link hidden by its style or the hidden attribute, or inside
            # an element hidden so, or by a class or ID a <style> element in
            # the same value hides.
            Pattern(
                'Pressfence CLI', 'Hidden or off-screen link', WARNING,
                'regex', '/' + leaving_out_fragments(hidden_link) + '/i'
            ),
            # An iframe hidden by more than its size, visibility or display,
            # which the collections' rules read: by the hidden attribute, a
            # width or height of 1, its opacity, a position off the screen,
            # a scale of 0 or a clip to nothing, inside an element hidden so,
            # or by a class or ID a <style> element in the same value hides.
            # The page it loads runs unseen: a drive-by download, a miner,
            # an ad or affiliate page, or a page a click is lured onto.
            Pattern(
                'Pressfence CLI', 'Iframe hidden by other means', FAILURE,
                'regex',
                '/' + iframe + '(?:' + _has_attribute('hidden') + '|'
                + _first_attribute('width', one_pixel) + '|'
                + _first_attribute('height', one_pixel)
                + r'''|[^>]*?\bstyle\s*=\s*\\?["'][^"'>]*(?:opacity\s*:\s*'''
                + zero + '|' + gone + r'''))|<[a-z][^\s/>]*(?:'''
                + _has_attribute('hidden')
                + r'''|[^>]*?\bstyle\s*=\s*\\?["'][^"'>]*(?:opacity\s*:'''
                r'''\s*''' + zero + '|' + hiding
                + r'''))[^>]*>\s*(?:<[^/>][^>]*>\s*){0,3}''' + iframe + '|'
                + hidden_by_class(iframe, r'''opacity\s*:\s*''' + zero + '|'
                                  + hiding) + '/i'
            ),
            # The check written with ==, with void 0 or with typeof runs
            # the same.
            Pattern(
                'Pressfence CLI', 'NDSW or NDSJ injector', FAILURE,
                'regex', r'''/\bnds[jwx]\s*===?\s*(?:undefined\b|void\s*\(?'''
                r'''\s*0\b)|\btypeof\s*\(?\s*nds[jwx]\s*\)?\s*===?\s*\\?'''
                r'''["'`]undefined\\?["'`]/i'''
            ),
            # String['from'+'Char'+'Code'], window['ev'+'al'].
            Pattern(
                'Pressfence CLI', 'Property name assembled from string '
                'pieces', FAILURE, 'regex',
                r'''/\[\s*\\?["'`][a-z]{1,10}\\?["'`]\s*\+\s*\\?["'`]'''
                r'''[a-z]{1,10}\\?["'`]/i'''
            ),
            Pattern(
                'Pressfence CLI', 'Characters decoded with XOR', FAILURE,
                'regex',
                r'/(?:fromCharCode\s*\(|' + tagged_call('fromCharCode')
                + r')[^()]{0,40}\^|charCodeAt\s*\([^()]{0,30}\)\s*\^|'
                + tagged_call('charCodeAt') + r'`[^`]{0,30}`\s*\^/i'
            ),
            Pattern(
                'Pressfence CLI', 'Code run through new Function()',
                WARNING, 'regex',
                r'/\bnew\s+Function\s*\(|' + tagged_call('Function')
                # Function(code) makes the same function as new Function(code);
                # function( is not it.
                + r'|(?<![\w$])(?-i:Function)\s*\(/i'
            ),
            # The spam terms of wp-malware-scan (src/wp_malware_scan/iocs.py,
            # SPAM_TERMS) that no other rule finds; [url= opens a BBCode link
            # and telegra.ph is a publishing site without accounts.
            Pattern(
                'Pressfence CLI', 'Spam terms', WARNING, 'regex',
                r'/\b(?:levitra|tramadol|slot\s+gacor|judi\s+online|'
                r'replica\s+(?:watches|handbags|rolex)|fake\s+rolex|'
                r'no\s+credit\s+check\s+loan|porn\s+video|xxx\s+video|'
                r'escort\s+service|telegra\.ph)\b|\[url=/i', shown_text=True
            ),
            Pattern(
                'Pressfence CLI', 'Script loaded from a data: URI',
                FAILURE, 'regex',
                r'''/<script\b[^>]*\bsrc\s*=\s*\\?["']?\s*data:/i'''
            ),
            # Fake captchas that have the visitor paste a command into the
            # Windows Run box or a terminal (ClickFix). The command may be
            # given to navigator.clipboard.writeText() or kept in a variable
            # before it, as in const command = `powershell …`; …
            # writeText(command), or put in a text field that
            # document.execCommand("copy") copies.
            Pattern(
                'Pressfence CLI', 'Command copied to the clipboard',
                FAILURE, 'regex',
                r'''/(?:clipboard\s*\.\s*writeText\s*\(|'''
                + tagged_call(r'clipboard\s*\.\s*writeText')
                + r''')[^)]{0,300}''' + clipboard_command + '|'
                + clipboard_command + r'''[\s\S]{0,2000}?(?:clipboard\s*\.'''
                r'''\s*writeText\s*[(`]|''' + copy_command + ')|'
                + copy_command + r'''[\s\S]{0,2000}?''' + clipboard_command
                + '/i'
            ),
            Pattern(
                'Pressfence CLI', 'Script reading payment card fields',
                FAILURE, 'regex',
                r'''/<script\b[^>]*>(?:(?!<\/script)[\s\S]){0,5000}?\b(?:'''
                r'''cc[-_]?(?:num|number|cvv|cvc|exp)|card[-_]?(?:num|'''
                r'''number)|cvv|cvc2?)\b/i'''
            ),
            Pattern(
                'Pressfence CLI', 'WebSocket opened by stored code',
                WARNING, 'regex',
                r'/\bnew\s+(?:[\w$]+\s*\.\s*)*WebSocket\s*\(/i'
            ),
            # Six letters written as \u0064\u006f..., which no JSON encoder
            # produces for plain letters.
            Pattern(
                'Pressfence CLI', 'Unicode-escaped ASCII letters',
                FAILURE, 'regex',
                r'/(?:\\?\\u00(?:[46][1-9a-f]|[57][0-9a])|\\?\\u\{0*(?:'
                r'[46][1-9a-f]|[57][0-9a])\}){6}/i'
            ),
            # A call through an element of $GLOBALS, or through a variable
            # the same value declares global, which is the same variable:
            # $GLOBALS['a']($GLOBALS['b']) and global $a, $b; $a($b); call
            # whatever function name another piece of code put there.
            Pattern(
                'Pressfence CLI', 'Function called through a global variable',
                FAILURE, 'regex',
                r'''/\$GLOBALS\s*\[[^\]\n]{1,80}\]\s*'''
                r'''(?:\[[^\]\n]{0,40}\]\s*)*\(|\bglobal\s+[^;]*?'''
                r'''\$([a-z_]\w*)\b[^;]*;[\s\S]*?(?<![\w$>:])\$\1\s*\(/i'''
            ),
            # []["filter"]["constructor"]("code") reaches Function.
            Pattern(
                'Pressfence CLI', 'Function reached through constructor',
                FAILURE, 'regex',
                r'''/\[\s*\\?["'`]constructor\\?["'`]\s*\]\s*\(|'''
                r'''(?<!`)\[\s*\\?["'`]constructor\\?["'`]\s*\]\s*`|'''
                # [].filter.constructor and (() => {}).constructor are
                # Function too.
                r'''\.\s*constructor\s*\(|''' + tagged_call('constructor')
                + '/i'
            ),
            # A module script's import "…", import x from "…" and
            # export … from "…" load the module as import(…) does.
            Pattern(
                'Pressfence CLI', 'Remote module loaded by import',
                WARNING, 'regex', r'''/\bimport\s*\(\s*'''
                + other_host(host_alternatives(script_hosts))
                + r'''|\b(?:import|export)\b[\w$*{},\s]*?'''
                + other_host(host_alternatives(script_hosts)) + '/i'
            ),
            # A loader such as var s = document.createElement('script');
            # s.src = '…' holds no <script tag for IsHacked's rule to match.
            # Any src is reported but a quoted address on a trusted host or a
            # quoted relative one, which starts with neither a scheme nor two
            # slashes: an address assembled from pieces, such as
            # Google Analytics' ('https:' == document.location.protocol ?
            # 'https://ssl' : 'http://www') + '.google-analytics.com/ga.js',
            # could name any host.
            Pattern(
                'Pressfence CLI', 'Script element created by code and '
                'loaded from a domain that is not a trusted embed, analytics '
                'or consent provider', WARNING, 'regex',
                r'''/\bcreateElement\s*\(\s*\\?["'`]script\\?["'`]\s*\)'''
                r'''.{0,300}?(?:\.\s*src\s*=(?!=)\s*|\bsetAttribute\s*\('''
                r'''\s*\\?["'`]src\\?["'`]\s*,\s*|\bsrc\s*:\s*)(?!'''
                + js_to_host
                + js_removed + '(?:' + host_alternatives(script_hosts) + ')'
                + HOST_END + r'''|\\?["'`]''' + js_lead + '(?!'
                + js_any_scheme + '|' + js_slash + js_slash
                + r''')[^"'`\s\\])'''
                # jQuery.getScript(url), also as $.getScript(url), creates
                # the script element itself.
                + r'''|\bgetScript\s*\(\s*'''
                + other_host(host_alternatives(script_hosts)) + '/is'
            ),
            Pattern(
                'Pressfence CLI', 'Frame or object loaded from a data: '
                'URI', FAILURE, 'regex',
                r'''/<(?:iframe|frame|embed|object)\b[^>]*\b(?:src|data)'''
                r'''\s*=\s*\\?["']?\s*data:/i'''
            ),
            # A base element's address is where a browser loads every relative
            # address of the page from, wherever on the page the element is.
            Pattern(
                'Pressfence CLI', 'Base address on another site', WARNING,
                'regex',
                r'''/<base\b[^>]*?\bhref\s*=\s*\\?["']?\s*'''
                + other_address.format(hosts=SITE_HOSTS_PLACEHOLDER) + '/i'
            ),
            Pattern(
                'Pressfence CLI', 'Meta refresh to another site', WARNING,
                'regex',
                # http-equiv before or after content; a browser reads the
                # content as a number of seconds, a ; or a , and the address,
                # which url= may precede and quotes may surround.
                r'''/<meta\b(?=[^>]*http-equiv\s*=\s*\\?["']?refresh)[^>]*'''
                r'''\bcontent\s*=\s*\\?["']?\s*[\d.]*\s*[;,]?\s*'''
                r'''(?:url\s*=\s*)?\\?["']?\s*'''
                + other_address.format(hosts=SITE_HOSTS_PLACEHOLDER) + '/i'
            ),
            # Sign1 and other cloakers act only on visitors arriving from a
            # search engine or social network, which the site owner rarely is.
            # The referrer may be kept in a variable first, as in
            # var r = document.referrer; if (r.indexOf("google.") …), or
            # tested by a regular expression, as in
            # /google|bing/.test(document.referrer).
            Pattern(
                'Pressfence CLI', 'Code acting only on visitors from '
                'search engines', FAILURE, 'regex',
                r'/document\s*\.\s*referrer[\s\S]{0,300}?' + search_engine
                + '|' + search_engine
                + r'[\s\S]{0,300}?document\s*\.\s*referrer/i'
            ),
            # PHP that Code Snippets, WPCode or a loader such as
            # eval(get_option(...)) runs needs no <?php: a value reading the
            # request and running a command, loading or writing a file or
            # calling a function by a name held in a variable, as
            # $c = $_GET['c']; system($c); does. Where the input goes cannot
            # be read from the text, so both in one value are reported.
            Pattern(
                'Pressfence CLI', 'Request input and a command, file or '
                'function call in one value', WARNING, 'regex',
                '/(?:' + request_input + r')[\s\S]*?(?:' + dangerous_call
                + r')|(?:' + dangerous_call + r')[\s\S]*?(?:' + request_input
                + ')/i'
            ),
            Pattern(
                'Pressfence CLI', 'Redirect to another site', WARNING,
                'regex',
                r'/\blocation(?:\s*\.\s*href)?\s*=\s*' + site_other_host
                + r'|\blocation\s*\.\s*(?:replace|assign)\s*\(\s*'
                + site_other_host + '|'
                + tagged_call(r'location\s*\.\s*(?:replace|assign)')
                + site_other_host
                # window.open(address, '_self') opens the address in place
                # of the page, as _top and _parent do in a frame;
                # Object.assign(location, {href: address}) sets the
                # location's href.
                + r'''|\bopen\s*\(\s*''' + site_other_host
                + r'''[^"'`]*\\?["'`]\s*,\s*\\?["'`]_(?:self|top|parent)'''
                r'''\\?["'`]|\bassign\s*\(\s*(?:(?:window|self|top|parent|'''
                r'''document)\s*\.\s*)?location\s*,\s*\{[^}]{0,200}?\bhref'''
                r'''\s*:\s*''' + site_other_host
                # Setting location.host or location.hostname goes to that
                # host.
                + r'''|\blocation\s*\.\s*host(?:name)?\s*=\s*\\?["'`]'''
                + js_lead + '(?!' + js_removed + '(?:' + SITE_HOSTS_PLACEHOLDER
                + ')' + HOST_END + ')'
                + '/i'
            ),
            Pattern(
                'Pressfence CLI', 'Timer given a string of code', FAILURE,
                'regex',
                r'''/(?:\bset(?:Timeout|Interval)\s*\(\s*\\?["'`]|'''
                + tagged_call('set(?:Timeout|Interval)')
                + r'''`)[^"'`]{0,200}[;(=]/i'''
            ),
            # In an element, or on the link itself.
            Pattern(
                'Pressfence CLI', 'Links in an element hidden by size or '
                'opacity', WARNING, 'regex',
                '/' + leaving_out_fragments(link_hidden_by_size) + '/i'
            ),
            # Balada Injector and others rewrite the site's own address.
            Pattern(
                'Pressfence CLI', 'Site address holding markup', FAILURE,
                'regex', r'''/[<>"'\s]/''',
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
        if not family.startswith(MALDET_FAMILIES) \
                or family in MALDET_LEFT_OUT:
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
    Stops an iframe rule from matching WordPress's own embeds of other posts,
    which WordPress hides until their page has loaded. The rule for iframes
    from untrusted hosts is left as it is: anyone can give an iframe of any
    host the embed's attributes, and WordPress's wp-embed.js then shows it
    and, after a click in it, sends the whole page to that host; an embed of
    the site's own post is on one of the hosts that rule trusts.

    @param pattern Changed in place when its regular expression starts an
                   iframe tag.
    """
    entry = RULE_REGISTRY.get((pattern.source, pattern.upstream))
    # pressfence-hidden-iframe leaves the embeds out at each of its iframes.
    if pattern.kind == 'regex' and '<iframe' in pattern.value \
            and not (entry and entry[0] in ('ishacked-untrusted-iframe',
                                            'pressfence-hidden-iframe')):
        pattern.value = re.sub(
                r'<iframe(?:\\b)?',
                lambda match: r'<iframe\b(?!' + WORDPRESS_EMBED + ')',
                pattern.value,
                count=1
            )


# A /* */ comment, written so that its end is found without backtracking.
BLOCK_COMMENT = r'\/\*[^*]*\*+(?:[^\/*][^*]*\*+)*\/'

# The comments each language allows wherever it allows a space between two
# pieces of code. A line comment has to run to the end of its line, so that a
# rule cannot match the start of a line comment and then text inside it.
COMMENTS = {
        'css': [BLOCK_COMMENT],
        # JavaScript also ends a line at U+2028 and U+2029, reads <!-- and
        # --> as starting a line comment, and takes U+FEFF as a space.
        'js': [
            BLOCK_COMMENT,
            r'(?:\/\/|<!--|-->)[^\n\r\u2028\u2029]*(?![^\n\r\u2028\u2029])',
            r'\ufeff'
        ],
        # #[ starts an attribute, not a comment.
        'php': [BLOCK_COMMENT, r'(?:\/\/|#(?!\[))[^\n\r]*(?![^\n\r])'],
        # MySQL runs the code in /*! */; -- starts a comment only before a
        # space.
        'sql': [
            r'\/\*(?!!)[^*]*\*+(?:[^\/*][^*]*\*+)*\/',
            r'(?:--(?=\s)|#)[^\n\r]*(?![^\n\r])'
        ],
    }

# The languages of the code each rule reads, by rule ID.
CODE_LANGUAGES = {
        'deep-malware-cleaner-eval-decoded': ('js',),
        'guardian-gaze-javascript-uri-xss': ('js',),
        'deep-malware-cleaner-obfuscated-script': ('js',),
        'ishacked-obfuscated-script': ('js',),
        'kvnbbg-document-write': ('js',),
        'pressfence-assembled-property-name': ('js',),
        'pressfence-clipboard-command': ('js',),
        'pressfence-constructor-call': ('js',),
        'pressfence-global-variable-call': ('php',),
        'pressfence-hex-escaped-script': ('js',),
        'pressfence-ndsw-injector': ('js',),
        'pressfence-new-function': ('js',),
        'pressfence-redirect': ('js',),
        'pressfence-remote-import': ('js',),
        'pressfence-script-loader': ('js',),
        'pressfence-search-engine-visitors-only': ('js',),
        'pressfence-string-timer': ('js',),
        'pressfence-websocket': ('js',),
        'pressfence-xor-decoding': ('js',),
        'scanforge-loader-function': ('js',),
        'kvnbbg-eval-usage': ('js', 'php'),
        'exploit-scanner-base64-decode': ('php',),
        'exploit-scanner-drop-table': ('php', 'sql'),
        'exploit-scanner-preg-replace-e': ('php',),
        'guardian-gaze-chr-payload': ('php',),
        'guardian-gaze-compressed-payload': ('php',),
        'guardian-gaze-php-backdoor': ('php',),
        'guardian-gaze-shell-command-user-input': ('php',),
        'ishacked-php-or-encoded-code': ('php',),
        'kvnbbg-dangerous-exec': ('php',),
        'kvnbbg-obfuscated-php-chain': ('php',),
        'kvnbbg-remote-code-loader': ('php',),
        'pressfence-request-input-call': ('php',),
        'deep-malware-cleaner-hidden-iframe': ('css',),
        'guardian-gaze-hidden-iframe': ('css',),
        'pressfence-hidden-iframe': ('css',),
        'pressfence-hidden-link': ('css',),
        'pressfence-links-hidden-by-size': ('css',),
    }


def allow_comments(pattern: Pattern) -> None:
    r"""
    Lets a rule reading code take a comment wherever it takes a space: \s
    outside a character class becomes a space or any comment of the rule's
    languages (CODE_LANGUAGES), so eval/**/( and eval// followed by a line
    break and ( match \beval\s*\( as eval ( does. A name followed at once
    by ( takes spaces and comments before the ( as well. In PHP, the gap
    also takes an @ or a \ before a function's name.

    @param pattern Changed in place when its rule reads code.
    """
    entry = RULE_REGISTRY.get((pattern.source, pattern.upstream))
    languages = CODE_LANGUAGES.get(entry[0]) if entry else None
    if pattern.kind != 'regex' or not languages:
        return
    alternatives = []
    for language in languages:
        for comment in COMMENTS[language]:
            # In a rule that reads SQL, /*! */ is code, not a comment.
            if comment not in alternatives and not (
                        comment == BLOCK_COMMENT and 'sql' in languages
                    ):
                alternatives.append(comment)
    if 'php' in languages:
        # PHP's @, which silences a call's errors, and the \ of the global
        # namespace may stand before a function's name, as in
        # eval(@base64_decode(…)) and <?php \system(…).
        alternatives.append(r'[@\\]')
    gap = r'(?:\s|' + '|'.join(alternatives) + ')'
    value = pattern.value
    pieces = []
    position = 0
    in_class = False
    while position < len(value):
        character = value[position]
        if character == '\\':
            pair = value[position:position + 2]
            if pair == r'\(' and not in_class and pieces \
                    and re.fullmatch(r'\w', pieces[-1]):
                # A name called right before its (, as in systemLoad(.
                pieces.append(gap + '*')
            pieces.append(gap if pair == r'\s' and not in_class else pair)
            position += 2
            continue
        pieces.append(character)
        position += 1
        if in_class:
            in_class = character != ']'
        elif character == '[':
            in_class = True
            # A ] right after [ or [^ is a character of the class.
            for opening in ('^', ']'):
                if value[position:position + 1] == opening:
                    pieces.append(opening)
                    position += 1
    if ''.join(pieces) != value:
        pattern.uncommented = value
        pattern.value = ''.join(pieces)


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
            'unless', 'option_name' and 'shown_text' when the pattern has
            them.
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
    if pattern.shown_text:
        match['shown_text'] = True
    return match


def rules(patterns: List[Pattern]) -> Iterator[Dict]:
    """
    @param patterns Every pattern of every collection.
    @return One rule for each pattern no earlier collection shares, with
            the pattern's source and upstream name as its provisional ID,
            which assign_ids() replaces, and the fingerprint of what it
            looks for and how severe it is.
    """
    seen = set()
    keys = set()
    for pattern in patterns:
        value = tuple(pattern.value) if isinstance(pattern.value, list) \
            else pattern.value
        key = (pattern.kind, value, tuple(pattern.exceptions))
        # A pattern two collections share is kept under the first one.
        if key in seen:
            continue
        seen.add(key)
        registry_key = (pattern.source, pattern.upstream)
        if registry_key in keys:
            raise RuntimeError(f'Two patterns named {registry_key}')
        keys.add(registry_key)
        match = rule_match(pattern)
        severity = pattern.severity.lower()
        rule = {
                'id': registry_key,
                **match,
                'severity': severity,
                'description': pattern.name,
                'source': pattern.source,
                'fingerprint': '%08x' % zlib.crc32(
                    json.dumps([match, severity], sort_keys=True).encode()
                )
            }
        if pattern.uncommented is not None:
            rule['sample_pattern'] = php_regex(pattern.uncommented)['pattern']
        yield rule


def assign_ids(
            rule_set: List[Dict],
            registry: Dict[Tuple[str, str], Tuple[str, int, str, bool]]
        ) -> List[Dict]:
    """
    Gives each rule its ID, version and generality from the registry, in the
    order db-scan tries them: failures first, specific rules before general
    ones, then by ID.

    @param rule_set The rules rules() built, with provisional IDs.
    @param registry As RULE_REGISTRY.
    @return The rules with their IDs and versions, without fingerprints.
    @raise SystemExit When a rule has no entry, its entry does not say
                     whether it is general, or its fingerprint differs from
                     the entry's: the message lists the entries to add or
                     to update, with the version raised when the change
                     should bring accepted rows back.
    """
    problems = []
    built = []
    for rule in rule_set:
        source, upstream = rule['id']
        entry = registry.get(rule['id'])
        if entry is None:
            slug = re.sub(r'[^a-z0-9]+', '-', f'{source} {upstream}'.lower())
            problems.append(
                    f'No entry for {source}: {rule["description"]}:\n'
                    f'    ({source!r}, {upstream!r}): '
                    f'({slug.strip("-")!r}, 1, {rule["fingerprint"]!r}, '
                    'True or False),'
                )
            continue
        identifier, version, fingerprint, general = entry
        if not isinstance(general, bool):
            problems.append(
                    f'Not classified: {identifier}; set True for a general '
                    'rule, False for a specific one'
                )
            continue
        if fingerprint != rule['fingerprint']:
            problems.append(
                    f'Changed: {identifier} ({source}: '
                    f'{rule["description"]}); confirm it, raising the '
                    'version to report accepted rows again:\n'
                    f'    ({source!r}, {upstream!r}): '
                    f'({identifier!r}, {version}, {rule["fingerprint"]!r}, '
                    f'{general}),'
                )
            continue
        built.append({
                'id': identifier,
                'version': version,
                'general': general,
                **{
                    key: value for key, value in rule.items()
                    if key not in ('id', 'fingerprint', 'sample_pattern')
                }
            })
    identifiers = [rule['id'] for rule in built]
    for identifier in sorted(set(identifiers)):
        if identifiers.count(identifier) > 1:
            problems.append(f'Rule ID {identifier} is given twice')
    if problems:
        raise SystemExit(
                'RULE_REGISTRY in scripts/build-db-scan-rules.py needs '
                'updating:\n' + '\n'.join(problems)
            )
    built.sort(key=lambda rule: (
            rule['severity'] != 'failure', rule['general'], rule['id']
        ))
    return built


# Stands in for the scanned site's hosts when rules are compared.
SAMPLE_HOSTS = r'example\.com'
REGEX_FLAGS = {'i': re.I, 'm': re.M, 's': re.S, 'x': re.X}
SEVERITY_RANK = {FAILURE.lower(): 2, WARNING.lower(): 1}
# The most texts built from one pattern, across its alternatives.
SAMPLE_LIMIT = 12


@lru_cache(maxsize=None)
def compiled(pattern: str, flags: str) -> re.Pattern:
    """
    @param pattern A rule's regular expression, with SITE_HOSTS_PLACEHOLDER.
    @param flags   Its flags, any of i, m, s and x.
    @return The expression compiled with SAMPLE_HOSTS as the site's hosts.
    """
    value = 0
    for flag in flags:
        value |= REGEX_FLAGS[flag]
    return re.compile(
            pattern.replace(SITE_HOSTS_PLACEHOLDER, SAMPLE_HOSTS),
            value
        )


def rule_matches(rule: Dict, text: str) -> bool:
    """
    @param rule A built rule; one with an option_name pattern never matches,
                since the text has no option name.
    @param text The text to test, as a column's content.
    @return Whether db-scan would report the text under the rule.
    """
    if 'option_name' in rule:
        return False
    if rule['kind'] == 'hex':
        data = text.encode('utf-8', 'surrogatepass')
        position = 0
        for part in rule['pattern'].split('*'):
            if not part:
                continue
            position = data.find(bytes.fromhex(part), position)
            if position < 0:
                return False
            position += len(part) // 2
    elif compiled(rule['pattern'], rule.get('flags', '')).search(text) \
            is None:
        return False
    return not any(
            compiled(spec['pattern'], spec.get('flags', '')).search(text)
            for spec in rule.get('unless', [])
        )


def regex_texts(items, groups: Dict[int, str]) -> List[str]:
    """
    Builds texts a parsed regular expression matches: one per alternative of
    each branch, with every repeat taken its minimum number of times (once
    when that is zero) and every character class by one of its members.

    @param items  The parsed expression, or a part of it.
    @param groups The text built for each numbered group so far, for
                  backreferences; filled in as groups are built.
    @return Up to SAMPLE_LIMIT texts; a text may fail to match where a
            lookaround restricts it, so callers test each one.
    """
    c = regex_constants
    texts = ['']
    for op, value in items:
        if op is c.LITERAL:
            options = [chr(value)]
        elif op is c.NOT_LITERAL:
            options = ['x' if value != ord('x') else 'y']
        elif op is c.ANY:
            options = ['a']
        elif op is c.IN:
            options = [class_member(value)]
        elif op is c.CATEGORY:
            options = [class_member([(op, value)])]
        elif op in (c.MAX_REPEAT, c.MIN_REPEAT):
            low, _, sub = value
            options = [text * max(low, 1) for text in regex_texts(sub, groups)]
        elif op is c.SUBPATTERN:
            group, sub = value[0], value[-1]
            options = regex_texts(sub, groups)
            if group:
                groups[group] = options[0]
        elif op is c.BRANCH:
            options = [
                    text for branch in value[1]
                    for text in regex_texts(branch, groups)
                ][:SAMPLE_LIMIT]
        elif op is c.GROUPREF:
            options = [groups.get(value, '')]
        elif op is c.ASSERT and value[0] == 1:
            # A lookahead adds no text, but its groups are referred to later.
            regex_texts(value[1], groups)
            options = ['']
        else:
            options = ['']
        texts = [text + option for text in texts for option in options]
        texts = texts[:SAMPLE_LIMIT]
    return texts


def class_member(items) -> str:
    """
    @param items A parsed character class.
    @return A character the class matches.
    """
    c = regex_constants
    members = []
    negated = False
    for op, value in items:
        if op is c.NEGATE:
            negated = True
        elif op is c.LITERAL:
            members.append(chr(value))
        elif op is c.RANGE:
            members.append(chr(value[0]))
        elif op is c.CATEGORY:
            name = str(value)
            members.append(
                    '1' if name.endswith('_DIGIT') and 'NOT' not in name
                    else ' ' if name.endswith('_SPACE') and 'NOT' not in name
                    else 'a'
                )
    if negated:
        return next(char for char in 'xa1 ' if char not in members)
    return members[0] if members else 'a'


def sample_texts(rule: Dict) -> List[str]:
    """
    @param rule A built rule.
    @return Texts the rule matches: its signature for a hex rule, or texts
            built from its regular expression; none for a rule with an
            option_name pattern.
    """
    if 'option_name' in rule:
        return []
    if rule['kind'] == 'hex':
        texts = [b''.join(
                bytes.fromhex(part) for part in rule['pattern'].split('*')
            ).decode('utf-8', 'replace')]
    else:
        flags = 0
        for flag in rule.get('flags', ''):
            flags |= REGEX_FLAGS[flag]
        texts = regex_texts(regex_parser.parse(
                rule.get('sample_pattern', rule['pattern'])
                .replace(SITE_HOSTS_PLACEHOLDER, SAMPLE_HOSTS),
                flags
            ), {})
    return [text for text in texts if rule_matches(rule, text)]


def drop_covered(rule_set: List[Dict]) -> Tuple[List[Dict], List[Tuple]]:
    """
    Leaves out each rule another rule covers: one at least as severe that
    matches every text built from it. The rules covering the most others are
    kept first, then by source and description. A rule is left out only for a
    rule that is kept, so every row the full set reports is still reported.

    @param rule_set The built rules.
    @return The rules kept, and each rule left out with the rule covering it.
    """
    samples = {rule['id']: sample_texts(rule) for rule in rule_set}
    covers = {
            rule['id']: [
                other['id'] for other in rule_set
                if other is not rule and samples[rule['id']]
                and SEVERITY_RANK[other['severity']]
                >= SEVERITY_RANK[rule['severity']]
                # Also amid other text: "PHP function name stored as a
                # value" matches str_rot13 as a whole value, not in a sentence.
                and all(
                    rule_matches(other, text)
                    and rule_matches(other, f'x {text} x')
                    for text in samples[rule['id']]
                )
            ]
            for rule in rule_set
        }
    covered_count = Counter(
            other for others in covers.values() for other in others
        )
    kept, dropped = {}, []
    for rule in sorted(
                rule_set,
                key=lambda rule: (
                    -covered_count[rule['id']],
                    rule['source'],
                    rule['description'],
                    rule['id']
                )
            ):
        cover = next(
                (other for other in covers[rule['id']] if other in kept),
                None
            )
        if cover is None:
            kept[rule['id']] = rule
        else:
            dropped.append((rule, kept[cover]))
    return list(kept.values()), dropped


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
        allow_comments(pattern)
    rule_set, dropped = drop_covered(list(rules(patterns)))
    rule_set = assign_ids(rule_set, RULE_REGISTRY)
    for rule, cover in sorted(dropped, key=lambda pair: pair[0]['id']):
        print(
                f"Left out {rule['source']}: {rule['description']}, "
                f"covered by {cover['source']}: "
                f"{cover['description']}",
                file=sys.stderr
            )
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
