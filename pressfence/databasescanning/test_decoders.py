import base64
import json
import time
import unittest
import urllib.parse

from . import decoders, matching

SCRIPT = '<script>fetch(1)</script>'


def script_rule() -> dict:
    """@return A rule matching an opening script tag."""
    return {'kind': 'regex', 'pattern': '<script\\b', 'flags': 'i'}


class TestView(unittest.TestCase):

    def test_match_maps_back_to_the_escapes(self):
        """
        A match in decoded text maps to the stored text it came from, and
        text a decoding left alone keeps its offsets.
        """
        stored = 'ab \\u003cscript\\u003e cd'
        text, segments = decoders.script_escapes(stored)
        view = decoders.View(text, decoders.View(stored), segments,
                             'JSON and JavaScript escapes')
        self.assertEqual(text, 'ab <script> cd')
        start = text.index('<script')
        self.assertEqual(view.stored_span(start, start + len('<script')),
                         (3, 15))
        self.assertEqual(view.stored_span(12, 14), (22, 24))

    def test_match_inside_a_piece_covers_the_whole_piece(self):
        """A match inside base64 covers the whole base64 string."""
        data = base64.b64encode(SCRIPT.encode()).decode()
        stored = f'[elementor-element k="x" data="{data}"]'
        text, segments = decoders.base64_runs(stored)
        view = decoders.View(text, decoders.View(stored), segments, 'base64')
        start = text.index('<script')
        self.assertEqual(view.stored_span(start, start + 7),
                         (stored.index(data), stored.index(data) + len(data)))


class TestDecodings(unittest.TestCase):

    def test_entities(self):
        self.assertEqual(
                decoders.html_entities('&lt;script&gt; &amp; x')[0],
                '<script> & x'
            )

    def test_wpbakery(self):
        body = base64.b64encode(urllib.parse.quote(SCRIPT).encode()).decode()
        self.assertEqual(
                decoders.wpbakery_raw(f'[vc_raw_js]{body}[/vc_raw_js]')[0],
                f'[vc_raw_js]{SCRIPT}[/vc_raw_js]'
            )

    def test_wpbakery_shortcodes_as_wordpress_reads_them(self):
        """
        A shortcode's content runs to the first closing shortcode of its
        kind, its tags stripped before decoding, in either case; an opening
        shortcode with no closing one after it is left as it is, and so is
        every later one of its kind.
        """
        body = base64.b64encode(urllib.parse.quote(SCRIPT).encode()).decode()
        self.assertEqual(
                decoders.wpbakery_raw(
                    f'[VC_RAW_HTML x="1"]{body[:8]}<br>{body[8:]}'
                    '[/vc_raw_html] [vc_raw_js]a'
                )[0],
                f'[VC_RAW_HTML x="1"]{SCRIPT}[/vc_raw_html] [vc_raw_js]a'
            )
        self.assertIsNone(decoders.wpbakery_raw(
                f'[vc_raw_js]{body}[vc_raw_html]{body}[/vc_raw_html'
            ))

    def test_script_escapes(self):
        """
        Every escape of a JSON or JavaScript string is decoded as
        json_decode() and a browser read it: \\xHH, \\uHHHH and \\u{H…} of
        any character, two \\u escapes of surrogates as one character, octal
        escapes, the short escapes such as \\n, a backslash before a line
        break, which is left out, and a backslash before any other
        character, which is that character, as Elementor's \\/ is a slash.
        Read from the left, \\\\u0041 is a backslash and the text u0041.
        """
        cases = [
                ("'\\x2f\\x2fa.example' \\u0068\\u{74}tp \\\\u0041 "
                 '\\\\\\u0041', "'//a.example' http \\u0041 \\A"),
                ('\\u00e1 \\xe1 \\u{1F600} \\ud83d\\ude00 \\ud83d',
                 '\u00e1 \u00e1 \U0001F600 \U0001F600 \ud83d'),
                ("window['\\145\\166\\141\\154'] \\0 \\08 \\400 \\8",
                 "window['eval'] \x00 \x008 \x200 8"),
                ('[{"html":"<script>eval\\/**\\/(\\"x\\")<\\/script>"}]',
                 '[{"html":"<script>eval/**/("x")</script>"}]'),
                ('a\\nb\\tc\\rd\\be\\ff\\vg', 'a\nb\tc\rd\be\ff\vg'),
                ("'\\ev\\al' 'ev\\\nal' 'a\\\r\nb' 'a\\\u2028b'",
                 "'eval' 'eval' 'ab' 'ab'"),
            ]
        for stored, read in cases:
            with self.subTest(stored=stored):
                self.assertEqual(decoders.script_escapes(stored)[0], read)
        self.assertIsNone(decoders.script_escapes('\\u{110000}'))

    def test_quotes_and_greater_than_signs_inside_values(self):
        """
        A > inside a quoted value is written &gt;; in a style value, a quote
        of the other kind is written as an entity and an unquoted value is
        quoted, in JSON too; values without any of these give no copy.
        """
        cases = [
                ('<script title="a>b" src="x">',
                 '<script title="a&gt;b" src="x">'),
                ("<a title='a>b'>", "<a title='a&gt;b'>"),
                ('<a title="&amp;a>b">', '<a title="&a&gt;b">'),
                ('<a style="font-family:\'x\';display:none">',
                 '<a style="font-family:&#39;x&#39;;display:none">'),
                ("<a style='a:\"b\";display:none'>",
                 "<a style='a:&quot;b&quot;;display:none'>"),
                ('<a style=display:none href=x>',
                 '<a style="display:none" href=x>'),
                ('<a style=\\"font:\'x\';display:none\\">',
                 '<a style=\\"font:&#39;x&#39;;display:none\\">'),
            ]
        for stored, read in cases:
            with self.subTest(stored=stored):
                self.assertEqual(decoders.tag_attributes(stored)[0], read)
        for stored in ('<p style="color:red" title="a">', '<p style="">',
                       '<a title="a&gt;b">', "<a style='font:\"x\"'"):
            with self.subTest(stored=stored):
                self.assertIsNone(decoders.tag_attributes(stored))

    def test_css_escapes_in_style_values(self):
        """
        In a style value, a backslash and up to six hexadecimal digits, then
        one optional space or line break, stand for that character; a
        backslash and any other character but a line break for that
        character; JSON escapes are decoded first in a value in JSON.
        """
        cases = [
                ('<a style="displ\\61 y:none">', '<a style="display:none">'),
                ('<a style="displ\\000061y:none">',
                 '<a style="display:none">'),
                ('<a style="displ\\61\r\ny:none">',
                 '<a style="display:none">'),
                ('<a style="\\64isplay:\\n\\one">',
                 '<a style="display:none">'),
                ('<a style="font:&#39;x&#39;;displ\\61 y:none">',
                 '<a style="font:&#39;x&#39;;display:none">'),
                ('<a style=\\"displ\\\\61 y:none\\">',
                 '<a style=\\"display:none\\">'),
            ]
        for stored, read in cases:
            with self.subTest(stored=stored):
                self.assertEqual(decoders.tag_attributes(stored)[0], read)
        self.assertIsNone(decoders.tag_attributes('<a style="a\\\nb">'))
        self.assertEqual(
                decoders.tag_attributes('<a title="a>displ\\61 y">')[0],
                '<a title="a&gt;displ\\61 y">'
            )

    def test_tags_read_as_a_browser_reads_them(self):
        """
        A tag whose quoted value is never closed takes in the rest of the
        text: no tag starts inside it.
        """
        self.assertIsNone(decoders.tag_attributes(
                '<a title=\'x> <img src="\\\\a.example/i.png">'
            ))

    def test_javascript_members(self):
        """
        A member reached through brackets and a quoted name is written with a
        dot, spaces, comments and escaped quotes allowed; ?. before a call,
        brackets or a name goes. A JSON array, an array index, a name that
        is not an identifier and a ternary ? .5 are left as they are.
        """
        for stored, decoded in (
                    ("window['eval']('x')", "window.eval('x')"),
                    ('document["write"](1)', 'document.write(1)'),
                    ("window /* c */ [ `setTimeout` ]('a;')",
                     "window.setTimeout('a;')"),
                    ("setTimeout?.('a;')", "setTimeout('a;')"),
                    ("window?.['eval']('x')", "window.eval('x')"),
                    ("location?.href = 'x'", "location.href = 'x'"),
                    ('{"js":"window[\\"eval\\"](1)"}',
                     '{"js":"window.eval(1)"}'),
                    ("''['constructor']['constructor']('x')()",
                     "''.constructor.constructor('x')()")
                ):
            with self.subTest(stored=stored):
                self.assertEqual(decoders.js_members(stored)[0], decoded)
        for stored in ('{"a":["b","c"],"d":[["e"]]}', 'x = a?.5:1',
                       'arr[0]', "a['b-c']", 'Why?. Yes', "['eval']"):
            with self.subTest(stored=stored):
                self.assertIsNone(decoders.js_members(stored))

    def test_srcdoc_pages(self):
        """
        An iframe's first srcdoc attribute gives its page, with entities and,
        in JSON, escapes decoded, each page on a line of its own; the rest of
        the text, and a srcdoc on any other tag, are left out.
        """
        self.assertEqual(
                decoders.iframe_documents(
                    '<p>a</p><iframe title="t" srcdoc="&lt;script&gt;x()'
                    '&lt;/script&gt;" srcdoc="&lt;b&gt;"></iframe>'
                    '<div srcdoc="&lt;i&gt;"></div>'
                    "<IFRAME srcdoc='&lt;p&gt;'></IFRAME> end"
                )[0],
                '<script>x()</script>\n<p>'
            )
        self.assertEqual(
                decoders.iframe_documents(
                    '{"html":"<iframe srcdoc=\\"\\u003cb\\u003e&lt;\\/b'
                    '&gt;\\"><\\/iframe>"}'
                )[0],
                '<b></b>'
            )
        self.assertIsNone(decoders.iframe_documents('<div srcdoc="x">'))

    def test_decodings_take_time_in_proportion_to_the_text(self):
        """
        Text built to make a search start over at every < or opening
        shortcode, 2,000,000 characters of it, takes each decoding well
        under a second, not the minutes a search that starts over takes.
        """
        for unit in ('<meta ', '<a x="', '<a href=', '<iframe srcdoc=x ',
                     'a[/*', "a['/*", 'a?.',
                     '[vc_raw_html]',
                     '[vc_raw_js', '<', '\\', '<a style="\\61 ',
                     '<svg><script>', '<svg><script>&#1', '<span hidden>',
                     '<!--', '</a', '&#1', 'a\u0430', 'a', 'A' * 76 + '\n'):
            text = unit * (2000000 // len(unit))
            for name, _triggers, decode in decoders.GENERIC_DECODINGS + [
                        (decoders.SHOWN_TEXT, (), decoders.shown_text)
                    ]:
                with self.subTest(unit=unit, decoding=name):
                    start = time.process_time()
                    decode(text)
                    self.assertLess(time.process_time() - start, 1)

    def test_base64_forwards_and_reversed(self):
        """
        A run of base64 holding text is decoded where it stands, also when
        it is stored reversed.
        """
        data = base64.b64encode(SCRIPT.encode()).decode()
        self.assertEqual(decoders.base64_runs(f'a {data} b')[0],
                         f'a {SCRIPT} b')
        self.assertEqual(decoders.base64_runs(f'a {data[::-1]} b')[0],
                         f'a {SCRIPT} b')

    def test_base64_in_lines(self):
        """
        Base64 broken into lines of 76 characters, as chunk_split() writes
        it, is decoded as one string; strings one per line, of other
        lengths, are decoded each on its own.
        """
        page = '<div>' + 'x' * 36 + '</div>' + SCRIPT
        data = base64.b64encode(page.encode()).decode()
        lines = '\r\n'.join(data[i:i + 76] for i in range(0, len(data), 76))
        self.assertEqual(decoders.base64_runs(f"'{lines}'")[0], f"'{page}'")
        # 28 and 32 characters, without padding, which would end a run.
        first = base64.b64encode(b'<script>a()</script>;').decode()
        second = base64.b64encode(b'<script>bcdef()</script>').decode()
        self.assertEqual(
                decoders.base64_runs(f'{first}\n{second}')[0],
                '<script>a()</script>;\n<script>bcdef()</script>'
            )

    def test_equals_sign_before_base64_kept(self):
        """
        An = before base64 decoded forwards, as in a query string, is kept,
        so base64 inside the decoded text is decoded in turn on its own.
        """
        inner = base64.b64encode(SCRIPT.encode()).decode()
        outer = base64.b64encode(inner.encode()).decode()
        self.assertEqual(decoders.base64_runs(f'?d={outer};')[0],
                         f'?d={inner};')
        self.assertEqual(decoders.base64_runs(f'?d={inner};')[0],
                         f'?d={SCRIPT};')

    def test_entities_in_svg_scripts(self):
        """
        Entities in the text of a script inside an SVG image are decoded,
        numeric ones also without their semicolon, as a browser decodes them
        there; in an HTML script, after the image's end and in a CDATA
        section they are text.
        """
        cases = [
                ("<svg><script>&#101;val('x')</script></svg>",
                 "<svg><script>eval('x')</script></svg>"),
                ('<SVG viewBox="0 0 1 1"><g><SCRIPT>&#x65val(1)</SCRIPT>',
                 '<SVG viewBox="0 0 1 1"><g><SCRIPT>eval(1)</SCRIPT>'),
                ('<svg><script><![CDATA[&#101;]]>&#101;</script></svg>',
                 '<svg><script><![CDATA[&#101;]]>e</script></svg>'),
            ]
        for stored, read in cases:
            with self.subTest(stored=stored):
                self.assertEqual(decoders.svg_scripts(stored)[0], read)
        for stored in ('<script>&#101;val(1)</script>',
                       '<svg></svg><script>&#101;val(1)</script>',
                       '<svg><text>&#101;</text></svg>'):
            with self.subTest(stored=stored):
                self.assertIsNone(decoders.svg_scripts(stored))

    def test_text_as_a_browser_shows_it(self):
        """
        The text a browser shows: comments, inline tags, the elements a
        browser does not show as text and hidden elements go, any other tag
        stands for a space, entities are decoded, characters that print
        nothing are removed, and Cyrillic and Greek lookalikes in a word
        with Latin letters are written as the Latin letters. Text written
        backwards for a right-to-left override is not turned round.
        """
        cases = [
                ('online&nbsp;casino', 'online\xa0casino'),
                ('online cas<span>ino</span>', 'online casino'),
                ('online <b class="x">casino</b>', 'online casino'),
                ('online cas&shy;ino', 'online casino'),
                ('online cas\u00adino cas\u200bino cas\u2060ino',
                 'online casino casino casino'),
                ('online cas&#105;no', 'online casino'),
                ('online cas<!-- x -->ino', 'online casino'),
                ('cas<span style="display:none">x</span>ino', 'casino'),
                ("cas<i style='visibility: hidden'>x</i>ino", 'casino'),
                ('<div hidden>a<div>b</div>c</div>d', ' d'),
                ('a <img hidden src="x.png"> b', 'a   b'),
                ('a<script>x()</script>b<style>p{}</style>c', 'a b c'),
                ('a<br>b<p>c</p>', 'a b c '),
                ('\u043enline casin\u043e', 'online casino'),
                ('\u202eonisac enilno', 'onisac enilno'),
            ]
        for stored, read in cases:
            with self.subTest(stored=stored):
                self.assertEqual(decoders.shown_text(stored)[0], read)
        for stored in ('online casino',
                       '\u041f\u0440\u0438\u0432\u0435\u0442 '
                       '\u043c\u0438\u0440',
                       'a < b &amp', '<p unclosed'):
            with self.subTest(stored=stored):
                self.assertIsNone(decoders.shown_text(stored))

    def test_base64_of_binary_data_left_alone(self):
        """
        Runs of base64 alphabet that decode to binary data, or are too short
        to hold a tag, are not decoded.
        """
        image = base64.b64encode(bytes(range(256))).decode()
        self.assertIsNone(decoders.base64_runs(
                f'<img src="data:image/png;base64,{image}">'
            ))
        self.assertIsNone(decoders.base64_runs(
                'md5 9e107d9d372bb6826bd81d3542a419d6'
            ))
        # Control characters are UTF-8, but not text.
        self.assertIsNone(decoders.base64_runs(
                base64.b64encode(bytes(range(1, 32))).decode()
            ))
        self.assertIsNone(decoders.base64_runs(
                base64.b64encode(b'<script>').decode()
            ))

    def test_nothing_to_decode(self):
        self.assertIsNone(decoders.script_escapes('no escapes'))
        self.assertIsNone(decoders.html_entities('no entities'))

    def test_entities_inside_tags(self):
        """
        Entities in a tag's attribute values are decoded as a browser decodes
        them: a numeric one also without its semicolon or with leading
        zeros, and in a value holding ">". Entities outside tags, and in a
        tag's or an attribute's name, are left as they are.
        """
        self.assertEqual(
                decoders.tag_attributes(
                    '<script src="https&#58;//a&#x2F;b" title=">&#0000000058'
                    '"> &lt;b&gt; <scr&#105;pt x&#61;y>'
                )[0],
                '<script src="https://a/b" title="&gt;:"> &lt;b&gt; '
                '<scr&#105;pt x&#61;y>'
            )
        self.assertIsNone(decoders.tag_attributes('&lt;script&gt; &#58;'))

    def test_addresses_read_as_a_browser_reads_them(self):
        """
        In an attribute holding an address, a browser strips spaces and
        control characters at either end, removes tabs and line breaks,
        reads a run of slashes and backslashes after an http(s), ws(s) or
        ftp scheme, or of two or more at the start, as //, a scheme without
        slashes as followed by //, and a backslash before ? or # as a slash.
        """
        cases = [
                ('<script src=" \x01https://a.example/x.js ">',
                 '<script src="https://a.example/x.js">'),
                ('<script src="ht\ttps://a.exa\nmple/x.js">',
                 '<script src="https://a.example/x.js">'),
                ('<iframe src="https:\\\\a.example/f">',
                 '<iframe src="https://a.example/f">'),
                ('<script src="\\\\a.example/x.js">',
                 '<script src="//a.example/x.js">'),
                ('<script src="/\\a.example/x.js">',
                 '<script src="//a.example/x.js">'),
                ('<script src="wss:\\\\a.example/x">',
                 '<script src="wss://a.example/x">'),
                ('<script src="https:\\/a.example/x.js">',
                 '<script src="https://a.example/x.js">'),
                ('<script src="HTTPS:a.example/x.js">',
                 '<script src="HTTPS://a.example/x.js">'),
                ('<script src="https:/a.example/x.js">',
                 '<script src="https://a.example/x.js">'),
                ('<a href="/a\\b?c\\d#e\\f">',
                 '<a href="/a/b?c\\d#e\\f">'),
                ('<img data-lazy-src="\\\\a.example/i.png">',
                 '<img data-lazy-src="//a.example/i.png">'),
                ('<a href="java\tscript:a()">',
                 '<a href="javascript:a()">'),
                ('<a href=\'\\\\a.example/\'>',
                 '<a href=\'//a.example/\'>'),
                ('<a href=\\\\a.example/>',
                 '<a href=//a.example/>'),
                ('<a title="\\\\a" href="a\\b">',
                 '<a title="\\\\a" href="a/b">'),
            ]
        for stored, read in cases:
            with self.subTest(stored=stored):
                self.assertEqual(decoders.tag_attributes(stored)[0], read)

    def test_addresses_a_browser_reads_as_written(self):
        """
        An address the browser reads as written gives no decoded text:
        two slashes, one slash, backslashes in a data: or javascript:
        address or after ?, and a scheme with nothing after it.
        """
        for stored in (
                    '<script src="https://a.example/x.js">',
                    '<script src="//a.example/x.js">',
                    '<a href="/page">',
                    '<a href="data:text/html,a\\b">',
                    '<a href="javascript:a(\'\\\\\')">',
                    '<a href="?q=a\\b">',
                    '<script src="https:">',
                    '<script src=\\"https:\\/\\/a.example\\/x.js\\">'
                ):
            with self.subTest(stored=stored):
                self.assertIsNone(decoders.tag_attributes(stored))

    def test_addresses_in_json(self):
        """
        A value quoted with \\" sits in a JSON string: \\/ is a slash and
        stays as it is stored, \\\\ is one backslash, and \\t a tab.
        """
        self.assertEqual(
                decoders.tag_attributes(
                    '<script src=\\"\\thttps:\\\\\\\\a.example'
                    '\\/x.js\\">'
                )[0],
                '<script src=\\"https://a.example\\/x.js\\">'
            )

    def test_meta_refresh_address(self):
        """
        The address of a meta refresh is read as an address, whatever the
        order of its attributes and the case of refresh; the content of
        another meta tag is not.
        """
        self.assertEqual(
                decoders.tag_attributes(
                    '<meta content="0; url=\'\\\\a.example/\'" '
                    'http-equiv="Refresh">'
                )[0],
                '<meta content="0; url=\'//a.example/\'" '
                'http-equiv="Refresh">'
            )
        self.assertEqual(
                decoders.tag_attributes(
                    '<meta http-equiv="refresh" '
                    'content="0;url=\' \\\\a.example/ \'">'
                )[0],
                '<meta http-equiv="refresh" content="0;url=\'//a.example/\'">'
            )
        self.assertIsNone(decoders.tag_attributes(
                '<meta name="x" content="0;\\\\a.example/">'
            ))


class TestMatchRows(unittest.TestCase):

    def setUp(self):
        matching.initialize([(1, script_rule())], '(?!)')

    def test_json_escapes_anywhere(self):
        """
        Escaped markup in any value is matched, at the escapes, with the
        decoding named.
        """
        stored = '{"html":"\\u003cscript\\u003e"}'
        self.assertEqual(
                matching.match_rows([(None, [stored])]),
                [[(1, 0, 9, 21, 'JSON and JavaScript escapes', None, None)]]
            )

    def test_stored_match_not_repeated(self):
        """
        A tag the stored value holds as it is gives one match, though the
        value's escapes are decoded too.
        """
        stored = '<script> \\u003cscript'
        self.assertEqual(
                matching.match_rows([(None, [stored])]),
                [[(1, 0, 0, 7, None, None, None),
                  (1, 0, 9, 21, 'JSON and JavaScript escapes', None, None)]]
            )

    def test_decodings_chain(self):
        """
        Elementor's cached widget is decoded from base64 and then from its
        JSON escapes.
        """
        widget = json.dumps({'settings': {'html': SCRIPT}}).replace(
                '<', '\\u003c'
            )
        data = base64.b64encode(widget.encode()).decode()
        stored = f'[elementor-element k="x" data="{data}"]'
        found = matching.match_rows([(None, [stored])])[0]
        self.assertEqual(
                [match[4] for match in found],
                ['base64, JSON and JavaScript escapes']
            )
        # The decoded piece is the widget with its escapes decoded too.
        text, start, end = found[0][5]
        self.assertEqual(text, json.dumps({'settings': {'html': SCRIPT}}))
        self.assertEqual(text[start:end], '<script')

    def test_javascript_member_matched_at_its_brackets(self):
        """
        A call the rules know written with brackets is matched, and maps
        back to the stored text from the object to the brackets' end.
        """
        matching.initialize(
                [(1, {'kind': 'regex', 'pattern': r'\bwindow\.eval\(',
                      'flags': 'i'})],
                '(?!)'
            )
        stored = "x; window['eval']('y')"
        self.assertEqual(
                [match[:5] for match in matching.match_rows(
                    [(None, [stored])]
                )[0]],
                [(1, 0, 3, 18, 'JavaScript members written in brackets')]
            )

    def test_srcdoc_page_matched_at_its_attribute(self):
        """
        A script in an iframe's srcdoc page is matched once: the tag
        attributes' decoding finds <script at &lt;script, and the page's own
        decoding finds the same tag, which starts at the same stored text.
        """
        stored = '<iframe srcdoc="&lt;script&gt;x()&lt;/script&gt;">'
        self.assertEqual(
                [match[:5] for match in matching.match_rows(
                    [(None, [stored])]
                )[0]],
                [(1, 0, 16, 26, 'tag attributes as a browser reads them')]
            )

    def test_match_found_by_two_decodings_once(self):
        """
        A match the stored value holds, which a decoding of an entity inside
        it finds again, is one match; so is a match at one position of a
        base64 string found through two chains of decodings after it, and a
        script tag found in a stored value and in its JSON escapes decoded,
        where the match runs on past the escape.
        """
        matching.initialize(
                [(1, {'kind': 'regex', 'pattern': '<a[^>]*>', 'flags': 'i'})],
                '(?!)'
            )
        stored = '<a title="&#8220;x&#8221;" href="/">'
        self.assertEqual(matching.match_rows([(None, [stored])]),
                         [[(1, 0, 0, len(stored), None, None, None)]])
        matching.initialize([(1, script_rule())], '(?!)')
        decoded = '<iframe srcdoc="&lt;script&gt;x()&lt;/script&gt;">'
        stored = base64.b64encode(decoded.encode()).decode()
        self.assertEqual(
                [match[4:6] for match in matching.match_rows(
                    [(None, [stored])]
                )[0]],
                [('base64, tag attributes as a browser reads them',
                  (decoded.replace('&lt;', '<'), 16, 23))]
            )
        matching.initialize([(1, {
                'kind': 'regex', 'pattern': r'<script>\s*\S', 'flags': 'i'
            })], '(?!)')
        stored = '{"html":"<script>\\n  x()<\\/script>"}'
        self.assertEqual(matching.match_rows([(None, [stored])]),
                         [[(1, 0, 9, 18, None, None, None)]])

    def test_base64_piece_decoded(self):
        """
        A match found by decoding base64 comes with the text of the base64
        string it is in, decoded, and where it matched there.
        """
        first = base64.b64encode(b'nothing to see in this text').decode()
        second = base64.b64encode(('Hi ' + SCRIPT).encode()).decode()
        stored = f'a {first} b {second} c'
        found = matching.match_rows([(None, [stored])])[0]
        self.assertEqual(found, [(
                1, 0, stored.index(second), len(stored) - 2, 'base64',
                ('Hi ' + SCRIPT, 3, 10), None
            )])

    def test_two_matches_in_one_base64_string(self):
        """
        Two matches in one base64 string are two matches, though both map
        to the whole string.
        """
        decoded = '<script>a</script><script>b</script>'
        stored = base64.b64encode(decoded.encode()).decode()
        found = matching.match_rows([(None, [stored])])[0]
        self.assertEqual(found, [
                (1, 0, 0, len(stored), 'base64', (decoded, 0, 7), None),
                (1, 0, 0, len(stored), 'base64', (decoded, 18, 25), None)
            ])

    def test_match_through_two_decodings_once(self):
        """
        A match in decoded base64 that the JSON escapes decoded after it
        leave as it was is one match.
        """
        decoded = '<script>x</script> \\u003cb\\u003e'
        stored = base64.b64encode(decoded.encode()).decode()
        found = matching.match_rows([(None, [stored])])[0]
        self.assertEqual([match[4:] for match in found],
                         [('base64', (decoded, 0, 7), None)])

    def test_wpbakery_piece_decoded(self):
        """
        A match in WPBakery's raw HTML comes with the shortcode's content
        decoded from base64 and percent-encoding.
        """
        data = base64.b64encode(
                urllib.parse.quote(SCRIPT).encode()
            ).decode()
        stored = f'[vc_raw_html]{data}[/vc_raw_html]'
        found = matching.match_rows([(None, [stored])])[0]
        self.assertEqual([match[5] for match in found], [(SCRIPT, 0, 7)])

    def test_entities_only_in_their_places(self):
        """
        HTML entities are decoded where a listed plugin prints them decoded,
        and nowhere else.
        """
        stored = '&lt;script&gt;'
        self.assertEqual(
                matching.match_rows([
                    (None, [stored], [['HTML entities']]),
                    (None, [stored], None),
                    (None, [stored])
                ]),
                [[(1, 0, 0, 10, 'HTML entities', None, None)], [], []]
            )


class TestTagAttributes(unittest.TestCase):

    def setUp(self):
        matching.initialize([(1, {
                'kind': 'regex', 'pattern': r'src="https://', 'flags': 'i'
            })], '(?!)')

    def test_found_in_any_value(self):
        """
        An address written with an entity is matched in any value, at the
        stored text from the address's start to the entity's end.
        """
        stored = '<script src="https&#58;//other.example/x.js">'
        self.assertEqual(
                matching.match_rows([(None, [stored])]),
                [[(1, 0, 8, 25, 'tag attributes as a browser reads them',
                   None, None)]]
            )

    def test_address_read_as_stored_matched_once(self):
        """
        A match in an address the decoding reads as stored, though it
        decodes an entity later in it, is the stored value's match only.
        """
        stored = '<script src="https://other.example/x.js?a&amp;b">'
        self.assertEqual(
                matching.match_rows([(None, [stored])]),
                [[(1, 0, 8, 21, None, None, None)]]
            )

    def test_once_where_every_entity_is_decoded(self):
        """
        Where a place decodes every entity, a match is reported once, under
        that decoding.
        """
        stored = '<script src="https&#58;//other.example/x.js">'
        self.assertEqual(
                matching.match_rows([(None, [stored], [['HTML entities']])]),
                [[(1, 0, 8, 25, 'HTML entities', None, None)]]
            )


class TestPlaces(unittest.TestCase):

    COLUMNS = ['option_name', 'option_value']

    def test_row_selected_by_key(self):
        """An option is decoded when its name is listed."""
        places = decoders.table_places('wp_options', self.COLUMNS)
        self.assertEqual(
                decoders.row_decodings(places, self.COLUMNS, {
                    'option_name': 'cookie_notice_options',
                    'option_value': ''
                }),
                [[], ['HTML entities']]
            )
        self.assertIsNone(decoders.row_decodings(places, self.COLUMNS, {
                'option_name': 'blogdescription', 'option_value': ''
            }))

    def test_table_named_without_its_prefix(self):
        """
        A table is found whatever its prefix, even one without an underscore,
        and only when it has the place's columns.
        """
        self.assertTrue(decoders.table_places('jvxlzchfcm_scripts',
                                              ['snippet']))
        self.assertFalse(decoders.table_places('wp_hfcm_scripts', ['name']))
        self.assertFalse(decoders.table_places('wp_postmeta', self.COLUMNS))
