import base64
import json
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
        text, segments = decoders.json_escapes(stored)
        view = decoders.View(text, decoders.View(stored), segments,
                             'JSON escapes')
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
        self.assertIsNone(decoders.json_escapes('no escapes'))
        self.assertIsNone(decoders.html_entities('no entities'))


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
                [[(1, 0, 9, 21, 'JSON escapes', None)]]
            )

    def test_stored_match_not_repeated(self):
        """
        A tag the stored value holds as it is gives one match, though the
        value's escapes are decoded too.
        """
        stored = '<script> \\u003cscript'
        self.assertEqual(
                matching.match_rows([(None, [stored])]),
                [[(1, 0, 0, 7, None, None),
                  (1, 0, 9, 21, 'JSON escapes', None)]]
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
                ['base64, JSON escapes']
            )
        # The decoded piece is the widget with its escapes decoded too.
        text, start, end = found[0][5]
        self.assertEqual(text, json.dumps({'settings': {'html': SCRIPT}}))
        self.assertEqual(text[start:end], '<script')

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
                ('Hi ' + SCRIPT, 3, 10)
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
                (1, 0, 0, len(stored), 'base64', (decoded, 0, 7)),
                (1, 0, 0, len(stored), 'base64', (decoded, 18, 25))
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
                         [('base64', (decoded, 0, 7))])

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
                [[(1, 0, 0, 10, 'HTML entities', None)], [], []]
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
