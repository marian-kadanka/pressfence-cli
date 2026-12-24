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
from typing import Dict, Iterator, List, Optional, Tuple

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
# because browsers remove them from an address.
HOST_END = r'''(?::\d+)?(?:[/"'\\ >?#]|$)'''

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

# A script tag with code of its own, as against one loading a file. Structured
# data (type application/ld+json) is never run by a browser; only that tag is
# passed over, so a script beside it still matches. Its slash is escaped in
# JSON page-builder data.
INLINE_SCRIPT = r'/<script\b(?![^>]*\bsrc\s*=)(?![^>]*\btype\s*=\s*\\?' \
    r'["\']?application\\?\/ld\+json)[^>]*>\s*[^<\s]/i'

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
            'deep-malware-cleaner-hidden-iframe', 1, '7dc62bc3', False
        ),
        ('Deep Malware Cleaner', 'db_js_eval_decoded'): (
            'deep-malware-cleaner-eval-decoded', 1, '7a8231a4', False
        ),
        ('Deep Malware Cleaner', 'db_script_obfuscated'): (
            'deep-malware-cleaner-obfuscated-script', 1, '3e6a8166', False
        ),
        (
            'Exploit Scanner',
            'Decodes text using uuencoding. Could be used to hide '
            'malicious code.'
        ): ('exploit-scanner-uudecode', 1, '5b1bb240', True),
        (
            'Exploit Scanner',
            'Decodes/encodes text using ROT13. Could be used to hide '
            'malicious code.'
        ): ('exploit-scanner-str-rot13', 1, '4fd87a67', True),
        ('Exploit Scanner', 'Possible database table deletion'): (
            'exploit-scanner-drop-table', 1, '7e6ee40c', True
        ),
        ('Exploit Scanner', 'Possible output of restricted variables'): (
            'exploit-scanner-request-variable-output', 1, 'e4dfea74', True
        ),
        (
            'Exploit Scanner',
            'Tells a hacker what operating system your server is '
            'running'
        ): ('exploit-scanner-uname', 1, '80f99140', True),
        (
            'Exploit Scanner',
            'The e modifier in preg_replace can be used to execute '
            'malicious code'
        ): ('exploit-scanner-preg-replace-e', 1, 'e10e185f', False),
        (
            'Exploit Scanner',
            'This may be a script used by hackers to get control of '
            'your server'
        ): ('exploit-scanner-shellbot', 1, '244f2699', False),
        (
            'Exploit Scanner',
            'Used by malicious scripts to decode previously obscured '
            'data/programs'
        ): ('exploit-scanner-base64-decode', 1, 'd8922f0d', True),
        ('Guardian Gaze', 'Compressed Payload Execution'): (
            'guardian-gaze-compressed-payload', 1, '0bedd851', False
        ),
        ('Guardian Gaze', 'Hidden Iframe'): (
            'guardian-gaze-hidden-iframe', 1, 'c846f4fd', False
        ),
        ('Guardian Gaze', 'Inline Event XSS'): (
            'guardian-gaze-inline-event-xss', 1, '0d631108', True
        ),
        ('Guardian Gaze', 'JavaScript URI XSS'): (
            'guardian-gaze-javascript-uri-xss', 1, '7dae128d', True
        ),
        ('Guardian Gaze', 'Obfuscated Character Payload'): (
            'guardian-gaze-chr-payload', 1, '0b51cee2', False
        ),
        ('Guardian Gaze', 'PHP Backdoor Injection'): (
            'guardian-gaze-php-backdoor', 1, 'a13194d1', False
        ),
        ('Guardian Gaze', 'SEO Spam'): (
            'guardian-gaze-seo-spam', 1, '1532480a', True
        ),
        ('Guardian Gaze', 'Shell Command With User Input'): (
            'guardian-gaze-shell-command-user-input', 1, '5c2c6d38', False
        ),
        ('Guardian Gaze', 'Suspicious Hex Encoding'): (
            'guardian-gaze-hex-encoding', 1, '5d540206', True
        ),
        (
            'IsHacked',
            'Iframe loaded from a domain that is not a trusted embed '
            'provider'
        ): ('ishacked-untrusted-iframe', 2, 'bd37ec34', True),
        ('IsHacked', 'Inline script'): (
            'ishacked-inline-script', 1, '84d3a6bc', True
        ),
        ('IsHacked', 'Obfuscated script'): (
            'ishacked-obfuscated-script', 1, '35019362', True
        ),
        ('IsHacked', 'PHP or encoded code stored in the database'): (
            'ishacked-php-or-encoded-code', 1, '1c7b0cae', True
        ),
        (
            'IsHacked',
            'Script loaded from a domain that is not a trusted embed,'
            ' analytics or consent provider'
        ): ('ishacked-untrusted-script', 2, '5affaabf', True),
        ('Kvnbbg/wp-malware-scanner', 'dangerous_exec'): (
            'kvnbbg-dangerous-exec', 1, '18f05304', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'document_write'): (
            'kvnbbg-document-write', 1, '9a8c6e59', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'eval_usage'): (
            'kvnbbg-eval-usage', 1, 'ea6d1315', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'obfuscated_php_chain'): (
            'kvnbbg-obfuscated-php-chain', 1, 'aa8fe98d', True
        ),
        ('Kvnbbg/wp-malware-scanner', 'remote_code_loader'): (
            'kvnbbg-remote-code-loader', 1, 'a5d993df', True
        ),
        ('Linux Malware Detect', 'js.downloader.email-phishing.148'): (
            'maldet-js-downloader-email-phishing-148', 1, 'e7ab8840', False
        ),
        ('Linux Malware Detect', 'js.inject.doubletap.c2.152'): (
            'maldet-js-inject-doubletap-c2-152', 1, '2d2addff', False
        ),
        ('Linux Malware Detect', 'js.inject.fakejquery02.153'): (
            'maldet-js-inject-fakejquery02-153', 1, '32e162fd', False
        ),
        ('Linux Malware Detect', 'js.inject.webrtcskim.c2ip.154'): (
            'maldet-js-inject-webrtcskim-c2ip-154', 1, 'bdd28f09', False
        ),
        ('Linux Malware Detect', 'js.inject.webrtcskim.icepass.155'): (
            'maldet-js-inject-webrtcskim-icepass-155', 1, '9135c61c', False
        ),
        ('Linux Malware Detect', 'js.inject.webrtcskim.sdp.156'): (
            'maldet-js-inject-webrtcskim-sdp-156', 1, '54e21822', False
        ),
        ('Linux Malware Detect', 'js.malware.generic.157'): (
            'maldet-js-malware-generic-157', 1, 'b0a6d191', False
        ),
        ('Linux Malware Detect', 'web.exploit.generic.1044'): (
            'maldet-web-exploit-generic-1044', 1, 'ab75c0e8', False
        ),
        ('Linux Malware Detect', 'web.exploit.sqlinj.1047'): (
            'maldet-web-exploit-sqlinj-1047', 1, '5b7d05fb', False
        ),
        ('Linux Malware Detect', 'web.exploit.sqlinj.1048'): (
            'maldet-web-exploit-sqlinj-1048', 1, '4e339486', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1049'): (
            'maldet-web-generic-generic-1049', 1, 'f0d38dc2', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1050'): (
            'maldet-web-generic-generic-1050', 1, 'eb03ee9e', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1051'): (
            'maldet-web-generic-generic-1051', 1, '93df1324', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1052'): (
            'maldet-web-generic-generic-1052', 1, '56661c50', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1053'): (
            'maldet-web-generic-generic-1053', 1, 'dac20249', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1054'): (
            'maldet-web-generic-generic-1054', 1, '8a264abe', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1055'): (
            'maldet-web-generic-generic-1055', 1, '26b529dc', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1056'): (
            'maldet-web-generic-generic-1056', 1, 'e561afe1', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1057'): (
            'maldet-web-generic-generic-1057', 1, 'f65ad469', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1058'): (
            'maldet-web-generic-generic-1058', 1, '61036c70', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1059'): (
            'maldet-web-generic-generic-1059', 1, '660fd8d4', False
        ),
        ('Linux Malware Detect', 'web.generic.generic.1060'): (
            'maldet-web-generic-generic-1060', 1, '56a61a1f', False
        ),
        ('Linux Malware Detect', 'web.phishing.auction.1061'): (
            'maldet-web-phishing-auction-1061', 1, '18744172', False
        ),
        ('ScanForge Database Security', 'adult dating'): (
            'scanforge-spam-adult-dating', 1, 'cc5ff7a5', True
        ),
        ('ScanForge Database Security', 'adult videos'): (
            'scanforge-spam-adult-videos', 1, '343b687d', True
        ),
        ('ScanForge Database Security', 'bet now'): (
            'scanforge-spam-bet-now', 1, 'e353e53c', True
        ),
        ('ScanForge Database Security', 'betting bonus'): (
            'scanforge-spam-betting-bonus', 1, '0494fb8d', True
        ),
        ('ScanForge Database Security', 'betting site'): (
            'scanforge-spam-betting-site', 1, '80ea422a', True
        ),
        ('ScanForge Database Security', 'bitcoin casino'): (
            'scanforge-spam-bitcoin-casino', 1, 'd230fb51', True
        ),
        ('ScanForge Database Security', 'buy backlinks'): (
            'scanforge-spam-buy-backlinks', 1, '79019595', True
        ),
        ('ScanForge Database Security', 'buy bitcoin online'): (
            'scanforge-spam-buy-bitcoin-online', 1, '87d26934', True
        ),
        ('ScanForge Database Security', 'casino bonus'): (
            'scanforge-spam-casino-bonus', 1, 'e6bf4066', True
        ),
        ('ScanForge Database Security', 'casino games'): (
            'scanforge-spam-casino-games', 1, '74a5ba4f', True
        ),
        ('ScanForge Database Security', 'cheap backlinks'): (
            'scanforge-spam-cheap-backlinks', 1, '3cd798f8', True
        ),
        ('ScanForge Database Security', 'cheap seo services'): (
            'scanforge-spam-cheap-seo-services', 1, 'ea7f27ef', True
        ),
        ('ScanForge Database Security', 'claim bonus'): (
            'scanforge-spam-claim-bonus', 1, 'd27fe2a5', True
        ),
        ('ScanForge Database Security', 'crypto casino'): (
            'scanforge-spam-crypto-casino', 1, 'c8b8ad12', True
        ),
        ('ScanForge Database Security', 'crypto giveaway'): (
            'scanforge-spam-crypto-giveaway', 1, 'e2a212a6', True
        ),
        ('ScanForge Database Security', 'free spins'): (
            'scanforge-spam-free-spins', 1, '4fdf8f21', True
        ),
        ('ScanForge Database Security', 'gambling website'): (
            'scanforge-spam-gambling-website', 1, '7cd37602', True
        ),
        ('ScanForge Database Security', 'instant loan'): (
            'scanforge-spam-instant-loan', 1, '59aefc3b', True
        ),
        ('ScanForge Database Security', 'live casino'): (
            'scanforge-spam-live-casino', 1, '336b3d6b', True
        ),
        ('ScanForge Database Security', 'loader_function'): (
            'scanforge-loader-function', 1, 'cc73167d', False
        ),
        ('ScanForge Database Security', 'nulled_backdoor'): (
            'scanforge-nulled-backdoor', 1, 'b8ed7b1e', False
        ),
        ('ScanForge Database Security', 'online betting'): (
            'scanforge-spam-online-betting', 1, '2d298729', True
        ),
        ('ScanForge Database Security', 'online casino'): (
            'scanforge-spam-online-casino', 1, '87beae1a', True
        ),
        ('ScanForge Database Security', 'payday loans'): (
            'scanforge-spam-payday-loans', 1, '2cce769f', True
        ),
        ('ScanForge Database Security', 'pharmacy online'): (
            'scanforge-spam-pharmacy-online', 1, 'f1c6a291', True
        ),
        ('ScanForge Database Security', 'poker online'): (
            'scanforge-spam-poker-online', 1, 'be22948e', True
        ),
        ('ScanForge Database Security', 'porn videos'): (
            'scanforge-spam-porn-videos', 1, 'b72bd685', True
        ),
        ('ScanForge Database Security', 'prescription drugs'): (
            'scanforge-spam-prescription-drugs', 1, '0caae6a6', True
        ),
        ('ScanForge Database Security', 'quick loans online'): (
            'scanforge-spam-quick-loans-online', 1, '805ef7bc', True
        ),
        ('ScanForge Database Security', 'sex dating'): (
            'scanforge-spam-sex-dating', 1, 'a5c8889d', True
        ),
        ('ScanForge Database Security', 'shell_c99'): (
            'scanforge-shell-c99', 1, '4b6d82ea', False
        ),
        ('ScanForge Database Security', 'shell_filesman'): (
            'scanforge-shell-filesman', 1, 'fd5ff21b', False
        ),
        ('ScanForge Database Security', 'shell_r57'): (
            'scanforge-shell-r57', 1, 'db41eac1', False
        ),
        ('ScanForge Database Security', 'sports betting'): (
            'scanforge-spam-sports-betting', 1, 'd904906c', True
        ),
        ('ScanForge Database Security', 'tracking_cookie'): (
            'scanforge-tracking-cookie', 1, '73a31374', False
        ),
        ('ScanForge Database Security', 'traffic_hijack'): (
            'scanforge-traffic-hijack', 1, '03705de8', False
        ),
        ('ScanForge Database Security', 'xxx videos'): (
            'scanforge-spam-xxx-videos', 1, 'd0f8b92d', True
        ),
        ('Pressfence CLI', 'Characters decoded with XOR'): (
            'pressfence-xor-decoding', 1, '390b8cff', False
        ),
        (
            'Pressfence CLI',
            'Code acting only on visitors from search engines'
        ): ('pressfence-search-engine-visitors-only', 1, '6bd7eeef', False),
        ('Pressfence CLI', 'Code run through javascript-obfuscator'): (
            'pressfence-javascript-obfuscator', 1, 'b56eab56', False
        ),
        ('Pressfence CLI', 'Code run through new Function()'): (
            'pressfence-new-function', 1, 'baf19cb8', True
        ),
        ('Pressfence CLI', 'Command copied to the clipboard'): (
            'pressfence-clipboard-command', 1, '14adbf33', False
        ),
        ('Pressfence CLI', 'Frame or object loaded from a data: URI'): (
            'pressfence-data-uri-frame', 1, '092b7206', False
        ),
        ('Pressfence CLI', 'Function reached through constructor'): (
            'pressfence-constructor-call', 1, '2cfdd25e', False
        ),
        ('Pressfence CLI', 'Hidden or off-screen link'): (
            'pressfence-hidden-link', 1, '663b674a', False
        ),
        (
            'Pressfence CLI',
            'Links in an element hidden by size or opacity'
        ): ('pressfence-links-hidden-by-size', 1, 'c272daa9', False),
        ('Pressfence CLI', 'Meta refresh to another site'): (
            'pressfence-meta-refresh', 1, '07936434', False
        ),
        ('Pressfence CLI', 'NDSW or NDSJ injector'): (
            'pressfence-ndsw-injector', 1, 'ee60a6a7', False
        ),
        (
            'Pressfence CLI',
            'Option named by 32 hex digits holding a base64-encoded '
            'serialized array'
        ): ('pressfence-hex-named-option', 1, '09daf481', False),
        ('Pressfence CLI', 'PHP function name stored as a value'): (
            'pressfence-php-function-name', 1, '0e32963b', False
        ),
        ('Pressfence CLI', 'Property name assembled from string pieces'): (
            'pressfence-assembled-property-name', 1, 'c709deb5', False
        ),
        ('Pressfence CLI', 'Redirect to another site'): (
            'pressfence-redirect', 1, '0536f01d', False
        ),
        ('Pressfence CLI', 'Remote module loaded by import()'): (
            'pressfence-remote-import', 2, '35795f14', False
        ),
        (
            'Pressfence CLI',
            'Script assembled from short hex-escaped strings'
        ): ('pressfence-hex-escaped-script', 1, '44dd9196', False),
        (
            'Pressfence CLI',
            'Script element created by code and loaded from a domain '
            'that is not a trusted embed, analytics or consent '
            'provider'
        ): ('pressfence-script-loader', 2, '9197e26e', False),
        ('Pressfence CLI', 'Script loaded from a data: URI'): (
            'pressfence-data-uri-script', 1, '81d227d4', False
        ),
        ('Pressfence CLI', 'Script reading payment card fields'): (
            'pressfence-card-skimmer', 1, '3a83ec40', False
        ),
        ('Pressfence CLI', 'Site address holding markup'): (
            'pressfence-site-address-markup', 1, '513888ad', False
        ),
        ('Pressfence CLI', 'Timer given a string of code'): (
            'pressfence-string-timer', 1, 'a8da12ad', False
        ),
        ('Pressfence CLI', 'Unicode-escaped ASCII letters'): (
            'pressfence-unicode-escaped-letters', 1, '769485e9', False
        ),
        ('Pressfence CLI', 'WebSocket opened by stored code'): (
            'pressfence-websocket', 1, '0d186cf6', True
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
                upstream: Optional[str] = None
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
        """
        self.source = source
        self.name = name
        self.severity = severity
        self.kind = kind
        self.value = value
        self.exceptions = exceptions or []
        self.option_name = option_name
        self.upstream = upstream if upstream is not None else name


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
            patterns.append(Pattern(
                    'ScanForge Database Security', f'{category} spam',
                    WARNING, 'regex', rf'/\b{re.escape(phrase)}/i',
                    upstream=phrase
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
                # javascript:void(0), javascript:void(0); and javascript:;
                # are links that do nothing and leave the work to an onclick
                # handler.
                value = value.replace(
                        'javascript:/',
                        r'javascript:(?!\s*(?:void\s*\(\s*0\s*\)\s*;?|;)'
                        r'\s*[\'"])/'
                    )
            if php_string(name) == 'Inline Event XSS':
                # A handler that is all of one of the documented ways of
                # loading a stylesheet late: this.onload=null;this.rel=
                # 'stylesheet' on a preload link, or this.media='all' on a
                # print-media one.
                value = value.replace(
                        r'''=\s*['"][^'"]{3,}''',
                        r'''=\s*['"](?!(?:this\.onload\s*=\s*null\s*;\s*)?'''
                        r'''this\.(?:rel\s*=\s*\\?['"]stylesheet\\?['"]|'''
                        r'''media\s*=\s*\\?['"][a-z, ]+\\?['"])\s*;?\s*'''
                        r'''['"])[^'"]{3,}''',
                        1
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
            value = r'/(?:\b(?:echo|print)\b|<\?=)[^;]{0,200}?' \
                r'(?:\$GLOBALS|\$_SERVER|\$_GET|\$_REQUEST|\$_POST)/i'
        if description == 'Possible database table deletion':
            # As published, "drop" may be any later text in any case, such
            # as class="dropdown" after a $wpdb-> call.
            value = r'/(?:\$wpdb->|mysql_)[^;]{0,300}?\bDROP\s+TABLE\b/i'
        severity = FAILURE if level == 'severe' else WARNING
        if value in (
                    '/uname -a/i', 'eval(',
                    r'/base64_decode\s*\(/i', '/str_rot13/i', '/uudecode/i'
                ):
            # Functions and a command that legitimate code and articles
            # about PHP or security name too.
            severity = WARNING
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
                exceptions=[
                    php_string(exception) for exception
                    in re.findall(SINGLE_QUOTED, exceptions)
                ],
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
    obfuscated = php_string(settings_checks[1])
    if obfuscated.count(r'|eval\s*\(') != 1:
        raise RuntimeError('IsHacked changed its obfuscated-script pattern')
    obfuscated = obfuscated.replace(r'|eval\s*\(', '')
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
            Pattern(
                'IsHacked', 'Script loaded from a domain that is not a '
                'trusted embed, analytics or consent provider', WARNING,
                'regex', unknown_source.format(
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
    # A quoted absolute address on a host other than the ones named, such
    # as "https://other.example/" or, in JSON, \"https:\/\/other.example\/\".
    other_host = r'''\\?["'](?:https?:)?\\?/\\?/(?!(?:{hosts})''' \
        + HOST_END + ')'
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
                'Pressfence CLI', 'Script assembled from short '
                'hex-escaped strings', FAILURE, 'regex',
                r"""/(?:["'](?:\\x[0-9a-f]{2}){1,12}["']\s*[;+,)]"""
                r"""[^"'\\]{0,40}){12}/i"""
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
            # A whole value, or a string in a serialized array.
            Pattern(
                'Pressfence CLI', 'PHP function name stored as a value',
                FAILURE, 'regex',
                r'/^\s*(?:' + '|'.join(functions) + r')\s*$|"(?:'
                + '|'.join(functions) + r')";/i'
            ),
            Pattern(
                'Pressfence CLI', 'Hidden or off-screen link', WARNING,
                'regex',
                r'''/<a\b[^>]*\bstyle\s*=\s*\\?["'][^"'>]*(?:display\s*:'''
                r'''\s*none|visibility\s*:\s*hidden|(?:left|top|text-indent)'''
                r'''\s*:\s*-\d{3,}px)|\bstyle\s*=\s*\\?["'][^"'>]*'''
                r'''(?:left|top|text-indent)\s*:\s*-\d{3,}px[^>]*>\s*'''
                r'''(?:<[^>]+>\s*){0,3}<a\b/i'''
            ),
            Pattern(
                'Pressfence CLI', 'NDSW or NDSJ injector', FAILURE,
                'regex', r'/\bnds[jwx]\s*===\s*undefined/i'
            ),
            # String['from'+'Char'+'Code'], window['ev'+'al'].
            Pattern(
                'Pressfence CLI', 'Property name assembled from string '
                'pieces', FAILURE, 'regex',
                r'''/\[\s*\\?["'][a-z]{1,10}\\?["']\s*\+\s*\\?["']'''
                r'''[a-z]{1,10}\\?["']/i'''
            ),
            Pattern(
                'Pressfence CLI', 'Characters decoded with XOR', FAILURE,
                'regex',
                r'/fromCharCode\s*\([^()]{0,40}\^|charCodeAt\s*\([^()]{0,30}\)'
                r'\s*\^/i'
            ),
            Pattern(
                'Pressfence CLI', 'Code run through new Function()',
                WARNING, 'regex', r'/\bnew\s+Function\s*\(/i'
            ),
            Pattern(
                'Pressfence CLI', 'Script loaded from a data: URI',
                FAILURE, 'regex',
                r'''/<script\b[^>]*\bsrc\s*=\s*\\?["']?\s*data:/i'''
            ),
            # Fake captchas that have the visitor paste a command into the
            # Windows Run box or a terminal (ClickFix).
            Pattern(
                'Pressfence CLI', 'Command copied to the clipboard',
                FAILURE, 'regex',
                r'''/clipboard\.writeText\s*\([^)]{0,300}(?:powershell|'''
                r'''mshta|cmd(?:\.exe)?\s+\/c|\bcurl\s|\bwget\s|bash\s+-c|'''
                r'''\biex\b|invoke-)/i'''
            ),
            Pattern(
                'Pressfence CLI', 'Script reading payment card fields',
                FAILURE, 'regex',
                r'''/<script\b[^>]*>[^<]{0,5000}?\b(?:cc[-_]?(?:num|number|'''
                r'''cvv|cvc|exp)|card[-_]?(?:num|number)|cvv|cvc2?)\b/i'''
            ),
            Pattern(
                'Pressfence CLI', 'WebSocket opened by stored code',
                WARNING, 'regex', r'/\bnew\s+WebSocket\s*\(/i'
            ),
            # Six letters written as \u0064\u006f..., which no JSON encoder
            # produces for plain letters.
            Pattern(
                'Pressfence CLI', 'Unicode-escaped ASCII letters',
                FAILURE, 'regex',
                r'/(?:\\?\\u00(?:[46][1-9a-f]|[57][0-9a])){6}/i'
            ),
            # []["filter"]["constructor"]("code") reaches Function.
            Pattern(
                'Pressfence CLI', 'Function reached through constructor',
                FAILURE, 'regex',
                r'''/\[\s*\\?["']constructor\\?["']\s*\]\s*\(/i'''
            ),
            Pattern(
                'Pressfence CLI', 'Remote module loaded by import()',
                WARNING, 'regex', r'''/\bimport\s*\(\s*''' + other_host.format(
                    hosts=host_alternatives(script_hosts)
                ) + '/i'
            ),
            # A loader such as var s = document.createElement('script');
            # s.src = '…' holds no <script tag for IsHacked's rule to match.
            # Any src is reported but a quoted address on a trusted host or a
            # quoted relative one: an address assembled from pieces, such as
            # Google Analytics' ('https:' == document.location.protocol ?
            # 'https://ssl' : 'http://www') + '.google-analytics.com/ga.js',
            # could name any host.
            Pattern(
                'Pressfence CLI', 'Script element created by code and '
                'loaded from a domain that is not a trusted embed, analytics '
                'or consent provider', WARNING, 'regex',
                r'''/\bcreateElement\s*\(\s*\\?["']script\\?["']\s*\)'''
                r'''.{0,300}?(?:\.src\s*=(?!=)\s*|\bsetAttribute\s*\(\s*'''
                r'''\\?["']src\\?["']\s*,\s*)(?!\\?["'](?:(?:https?:)?'''
                r'''\\?/\\?/(?:''' + host_alternatives(script_hosts)
                + ')' + HOST_END + r'''|(?![a-z][a-z0-9+.\-]*:|\\?/\\?/)'''
                r'''[^"'\s]))/is'''
            ),
            Pattern(
                'Pressfence CLI', 'Frame or object loaded from a data: '
                'URI', FAILURE, 'regex',
                r'''/<(?:iframe|frame|embed|object)\b[^>]*\b(?:src|data)'''
                r'''\s*=\s*\\?["']?\s*data:/i'''
            ),
            Pattern(
                'Pressfence CLI', 'Meta refresh to another site', WARNING,
                'regex',
                r'''/<meta\b[^>]*http-equiv\s*=\s*\\?["']?refresh[^>]*'''
                # The address is not quoted inside content="0;url=...".
                r'''url\s*=\s*\\?["']?\s*'''
                + site_other_host[len(r'''\\?["']'''):] + '/i'
            ),
            # Sign1 and other cloakers act only on visitors arriving from a
            # search engine or social network, which the site owner rarely is.
            Pattern(
                'Pressfence CLI', 'Code acting only on visitors from '
                'search engines', FAILURE, 'regex',
                r'/document\.referrer[^;]{0,120}(?:google|bing|yahoo|yandex|'
                r'facebook|instagram)\./i'
            ),
            Pattern(
                'Pressfence CLI', 'Redirect to another site', WARNING,
                'regex',
                r'/\blocation(?:\.href)?\s*=\s*' + site_other_host
                + r'|\blocation\.(?:replace|assign)\s*\(\s*' + site_other_host
                + '/i'
            ),
            Pattern(
                'Pressfence CLI', 'Timer given a string of code', FAILURE,
                'regex',
                r'''/\bset(?:Timeout|Interval)\s*\(\s*\\?["'][^"']{0,200}'''
                r'''[;(=]/i'''
            ),
            Pattern(
                'Pressfence CLI', 'Links in an element hidden by size or '
                'opacity', WARNING, 'regex',
                r'''/\bstyle\s*=\s*\\?["'](?:[^"'>]*(?:font-size|opacity)'''
                r'''\s*:\s*0(?![.\d])|(?=[^"'>]*overflow\s*:\s*hidden)'''
                r'''[^"'>]*\b(?:max-)?height\s*:\s*0(?![.\d]))[^>]*>\s*'''
                r'''(?:<[^>]+>\s*){0,3}<a\b/i'''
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
        yield {
                'id': registry_key,
                **match,
                'severity': severity,
                'description': pattern.name,
                'source': pattern.source,
                'fingerprint': '%08x' % zlib.crc32(
                    json.dumps([match, severity], sort_keys=True).encode()
                )
            }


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
                    if key not in ('id', 'fingerprint')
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
                rule['pattern'].replace(SITE_HOSTS_PLACEHOLDER, SAMPLE_HOSTS),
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
