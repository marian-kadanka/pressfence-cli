import base64
import unittest
from unittest import mock

from . import matching


def regex(pattern: str, flags: str = '', **extra) -> dict:
    """
    @param pattern A regular expression for re.
    @param flags   Any of i, m, s and x.
    @param extra   unless or option_name, as in the rules file.
    @return The match of a regex rule.
    """
    return {'kind': 'regex', 'pattern': pattern, 'flags': flags, **extra}


class TestMatching(unittest.TestCase):

    def _match(self, rules, rows, hosts='www\\.example\\.test'):
        """
        @param rules (ID, match) of the table's rules in ID order.
        @param rows  (name, content values) of each row.
        @return The ID of the first rule match_rows() gives each row, or None
                for a row it gives no match.
        """
        matching.initialize(rules, hosts)
        return [
                matches[0][0] if matches else None
                for matches in matching.match_rows(rows)
            ]

    def test_first_rule_in_order_wins(self):
        """A row matching two rules lists the first one first."""
        self.assertEqual(
                self._match(
                    [(1, regex('eval')), (2, regex('atob'))],
                    [(None, ['eval(atob(x))']), (None, ['atob(x)']),
                     (None, ['plain'])]
                ),
                [1, 2, None]
            )

    def test_every_rule_and_place(self):
        """
        Every rule that matches a row is given, rule by rule in ID order, and
        each at every place it matches, in every column.
        """
        matching.initialize([(1, regex('atob')), (2, regex('eval'))], '(?!)')
        self.assertEqual(
                matching.match_rows(
                    [(None, ['eval(atob(x)); eval(y)', 'atob'])]
                ),
                [[(1, 0, 5, 9, None, None, None),
                  (1, 1, 0, 4, None, None, None),
                  (2, 0, 0, 4, None, None, None),
                  (2, 0, 15, 19, None, None, None)]]
            )

    def test_shown_text_read_by_marked_rules_only(self):
        """
        Only a rule marked shown_text reads the text a browser shows, and its
        match there is given at the stored text, with the decoding named.
        """
        matching.initialize([
                (1, regex(r'online\s+casino', 'i', shown_text=True)),
                (2, regex(r'online\s+casino', 'i'))
            ], '(?!)')
        self.assertEqual(
                matching.match_rows([(None, ['<p>online&nbsp;casino</p>'])]),
                [[(1, 0, 3, 21, 'text as a browser shows it', None, None)]]
            )

    def test_hex_every_place(self):
        """A hex signature is given at every place it matches."""
        matching.initialize(
                [(1, {'kind': 'hex', 'pattern': '6162*6364'})], '(?!)'
            )
        self.assertEqual(
                matching.match_rows([(None, ['ab cd ab cd ab'])]),
                [[(1, 0, 0, 5, None, None, None),
                  (1, 0, 6, 11, None, None, None)]]
            )

    def test_exception_clears_the_match_it_matches(self):
        """
        An exception clears a match whose own text it matches; the same text
        elsewhere in the column clears nothing.
        """
        rule = regex('remote [a-z.]+', unless=[{'pattern': 'wordpress\\.org'}])
        matching.initialize([(1, rule)], '(?!)')
        self.assertEqual(
                matching.match_rows([(None, [
                    'remote api.wordpress.org remote evil.example'
                ])]),
                [[(1, 0, 25, 44, None, None, None)]]
            )
        self.assertEqual(
                matching.match_rows([(None, [
                    'remote evil.example /* api.wordpress.org */'
                ])]),
                [[(1, 0, 0, 19, None, None, None)]]
            )

    def test_any_column_matches(self):
        """A rule matches when any of the row's content columns does."""
        self.assertEqual(
                self._match(
                    [(1, regex('<script'))],
                    [(None, ['<p>x</p>', '<script>x</script>', None])]
                ),
                [1]
            )

    def test_flags(self):
        """Without the i flag a pattern is case-sensitive."""
        self.assertEqual(
                self._match(
                    [(1, regex('YTo')), (2, regex('eval', 'i'))],
                    [(None, ['yto']), (None, ['EVAL'])]
                ),
                [None, 2]
            )

    def test_exception_clears_its_column_only(self):
        """An exception clears a match in the column it matches in."""
        rule = regex('remote [a-z.]+', unless=[{'pattern': 'wordpress\\.org'}])
        self.assertEqual(
                self._match(
                    [(1, rule)],
                    [(None, ['remote api.wordpress.org']),
                     (None, ['remote api.wordpress.org', 'remote x'])]
                ),
                [None, 1]
            )

    def test_option_name(self):
        """
        A rule with option_name matches only rows whose option_name column
        matches it, and never a row of a table without that column.
        """
        rule = regex('<', option_name={'pattern': '^(?:siteurl|home)$'})
        self.assertEqual(
                self._match(
                    [(1, rule)],
                    [('siteurl', ['https://a.test/<x']),
                     ('blogname', ['<b>Shop</b>']),
                     (None, ['https://a.test/<x'])]
                ),
                [1, None, None]
            )

    def test_site_hosts(self):
        """The placeholder takes the site's own hosts."""
        rule = regex(r'src="https://(?!(?:__SITE_HOSTS__)/)')
        self.assertEqual(
                self._match(
                    [(1, rule)],
                    [(None, ['src="https://www.example.test/a.js"']),
                     (None, ['src="https://evil.example/a.js"'])]
                ),
                [None, 1]
            )

    def test_hex_parts_in_order(self):
        """Each part of a hex signature has to come after the one before."""
        rule = {'kind': 'hex', 'pattern': '6162*6364'}
        self.assertEqual(
                self._match(
                    [(1, rule)],
                    [(None, ['ab then cd']), (None, ['cd then ab']),
                     (None, ['abcd'])]
                ),
                [1, None, 1]
            )

    def test_hex_compares_utf8_bytes(self):
        """Hex signatures see text as UTF-8 bytes."""
        rule = {'kind': 'hex', 'pattern': 'c3a1'}
        self.assertEqual(
                self._match([(1, rule)], [(None, ['á']), (None, ['a'])]),
                [1, None]
            )

    def test_binary_column(self):
        """A column read as bytes is matched as UTF-8 text."""
        self.assertEqual(
                self._match([(1, regex('eval'))], [(None, [b'eval(x)'])]),
                [1]
            )

    def test_match_position(self):
        """The match names the column and the matched text's place in it."""
        matching.initialize([(1, regex('ev+al'))], '(?!)')
        self.assertEqual(
                matching.match_rows([(None, ['x', 'an evval'])]),
                [[(1, 1, 3, 8, None, None, None)]]
            )

    def test_hex_match_position_in_text(self):
        """A hex match's place is given in characters, not bytes."""
        matching.initialize(
                [(1, {'kind': 'hex', 'pattern': '6162*6364'})], '(?!)'
            )
        self.assertEqual(
                matching.match_rows([(None, ['áá ab xx cd'])]),
                [[(1, 0, 3, 11, None, None, None)]]
            )


class TestPrefilter(unittest.TestCase):

    def _requirement(self, pattern: str):
        """@return What matching requires of a value for a pattern."""
        return matching.requirement(matching.regex_parser.parse(pattern))

    def test_requirement(self):
        """
        Every fixed text of a sequence is required, one alternative of every
        set of alternatives, as the alternative itself requires it, and
        nothing from what may be absent.
        """
        self.assertEqual(self._requirement(r'<script[^>]*>eval'),
                         ('and', ['<script', '>eval']))
        self.assertEqual(self._requirement('a(?:bcd|efg)'),
                         ('or', ['bcd', 'efg']))
        self.assertEqual(
                self._requirement(
                    r'String\.fromCharCode|document\s*\.\s*write\s*\('
                ),
                ('or', ['String.fromCharCode', ('and', ['document', 'write'])])
            )
        self.assertIsNone(self._requirement('(?:abcd)?x'))
        self.assertIsNone(self._requirement('abcd|x'))
        self.assertEqual(self._requirement('(?=abcd)x'), 'abcd')
        self.assertIsNone(self._requirement('(?!abcd)x'))
        self.assertEqual(self._requirement('(?:abcd){2,}'), 'abcd')

    def test_prefilter_requires_every_group(self):
        """
        A value lacking one of the groups is passed over without running the
        regex, though it holds another.
        """
        matcher = matching.RuleMatcher(
                1, regex('document\\s*\\.\\s*write'), '(?!)'
            )

        class Unused:
            def finditer(self, _value):
                raise AssertionError('the regex ran')

        matcher.regex = Unused()
        self.assertEqual(matcher._find_in_value(
                'document.title', b'document.title', 'document.title'
            ), [])

    def test_characters_re_takes_as_equal_are_kept(self):
        """
        A value whose matching text differs from the pattern only by
        characters Python's re takes as equal when ignoring case still
        reaches the regex: capital I with a dot, the long s and the Kelvin
        sign, which str.casefold() would have told apart.
        """
        matching.initialize([(1, regex('script', 'i')), (2, regex('ok', 'i'))],
                            '(?!)')
        self.assertEqual(
                [[m[0] for m in found] for found in matching.match_rows([
                    (None, ['<scr\u0130pt>']),
                    (None, ['<\u017fcript>']),
                    (None, ['O\u212a'])
                ])],
                [[1], [1], [2]]
            )

    def test_prefilter_skips_values_without_the_text(self):
        """A value without any required text is passed over."""
        matcher = matching.RuleMatcher(1, regex('eval\\s*\\(', 'i'), '(?!)')
        self.assertEqual(matcher.required, 'eval')
        self.assertEqual(
                matcher._find_in_value('EVAL (x)', b'EVAL (x)', 'eval (x)'),
                [(0, 6)]
            )
        self.assertEqual(matcher._find_in_value('evl(', b'evl(', 'evl('), [])


# A rule whose nested repetition backtracks without end on STALLING: forty
# a and then cb, which it never matches.
STALL = regex('(?:a+)+b')
STALLING = 'a' * 40 + 'cb'


@unittest.skipUnless(matching.CPU_TIMER, 'no timer counting CPU time')
class TestTimeLimit(unittest.TestCase):

    def setUp(self):
        # A short floor keeps the tests quick: with a rate of 1e-9 seconds
        # per character every limit here is the floor.
        floor = mock.patch.object(matching, 'LIMIT_FLOOR', 0.2)
        floor.start()
        self.addCleanup(floor.stop)

    def test_rule_stopped_others_matched(self):
        """
        A rule whose time on a value runs out is given as a Match of its own
        with start and end 0 and the CPU seconds it took; the next rule still
        matches the value, and the rule has its whole limit again on the next
        value.
        """
        matching.initialize([(1, STALL), (2, regex('eval\\('))], '(?!)', 1e-9)
        # The next value's copy decoded from JSON escapes has the rule search
        # it a second time.
        found, after = matching.match_rows(
                [(None, [STALLING + ' eval(x)']), (None, ['\\u003c aab'])]
            )
        self.assertEqual(
                [match[:6] for match in found],
                [(1, 0, 0, 0, None, None), (2, 0, 43, 48, None, None)]
            )
        self.assertGreaterEqual(found[0][6], 0.1)
        self.assertIsNone(found[1][6])
        self.assertEqual(after, [(1, 0, 7, 10, None, None, None)])

    def test_one_limit_for_a_value_and_its_copies(self):
        """
        A rule has one limit for a value and its decoded copies together:
        the timer is set once, with the limit, at the rule's first search of
        the value, runs on through the searches of the copies, and is
        stopped once after them.
        """
        value = '<b> \\u003cb\\u003e ' \
            + base64.b64encode(b'<b> and enough text').decode()
        matching.initialize([(1, regex('<b>'))], '(?!)', 1e-9)
        calls = []
        with mock.patch.object(matching.signal, 'setitimer',
                               lambda *arguments: calls.append(arguments)):
            found = matching.match_rows([(None, [value])])[0]
        self.assertEqual([match[6] for match in found], [None] * len(found))
        self.assertEqual(calls, [(matching.signal.ITIMER_VIRTUAL, 0.2),
                                 (matching.signal.ITIMER_VIRTUAL, 0)])

    def test_signal_raises_only_during_a_search(self):
        """
        The timer's signal ends a regular expression search that is running;
        outside a search it only notes that the time has run out, so the
        exception cannot come up in code between searches.
        """
        signal_number = matching.signal.SIGVTALRM
        self.addCleanup(setattr, matching._timer, 'searching', False)
        self.addCleanup(setattr, matching._timer, 'expired', False)
        matching._timer.searching = False
        matching._stop(signal_number, None)
        self.assertTrue(matching._timer.expired)
        matching._timer.searching = True
        with self.assertRaises(matching.RuleStopped):
            matching._stop(signal_number, None)

    def test_no_limit_without_rate_or_timer(self):
        """
        Without a calibrated rate, or on a system without the CPU-time
        timer, rules have no limit.
        """
        matching.initialize([(1, STALL)], '(?!)')
        self.assertIsNone(matching.seconds_per_character)
        with mock.patch.object(matching, 'CPU_TIMER', False):
            matching.initialize([(1, STALL)], '(?!)', 1e-9)
        self.assertIsNone(matching.seconds_per_character)

    def test_calibration_measures_the_rules(self):
        """
        Calibration gives the CPU seconds per character the rules take on
        the calibration text: more for more rules.
        """
        matching.initialize([(1, regex('eval\\('))], '(?!)')
        few = matching.calibrate()
        matching.initialize(
                [(index, regex(f'x{index}|<[a-z]+[^>]*>'))
                 for index in range(40)],
                '(?!)'
            )
        self.assertGreater(few, 0)
        self.assertGreater(matching.calibrate(), few)
