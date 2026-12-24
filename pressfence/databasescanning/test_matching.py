import unittest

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
                [[(1, 0, 5, 9, None, None), (1, 1, 0, 4, None, None),
                  (2, 0, 0, 4, None, None), (2, 0, 15, 19, None, None)]]
            )

    def test_hex_every_place(self):
        """A hex signature is given at every place it matches."""
        matching.initialize(
                [(1, {'kind': 'hex', 'pattern': '6162*6364'})], '(?!)'
            )
        self.assertEqual(
                matching.match_rows([(None, ['ab cd ab cd ab'])]),
                [[(1, 0, 0, 5, None, None), (1, 0, 6, 11, None, None)]]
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
                [[(1, 0, 25, 44, None, None)]]
            )
        self.assertEqual(
                matching.match_rows([(None, [
                    'remote evil.example /* api.wordpress.org */'
                ])]),
                [[(1, 0, 0, 19, None, None)]]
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
                [[(1, 1, 3, 8, None, None)]]
            )

    def test_hex_match_position_in_text(self):
        """A hex match's place is given in characters, not bytes."""
        matching.initialize(
                [(1, {'kind': 'hex', 'pattern': '6162*6364'})], '(?!)'
            )
        self.assertEqual(
                matching.match_rows([(None, ['áá ab xx cd'])]),
                [[(1, 0, 3, 11, None, None)]]
            )


class TestPrefilter(unittest.TestCase):

    def _texts(self, pattern: str, flags: int = 0):
        """@return The required texts matching finds for a pattern."""
        return matching.required_texts(
                matching.regex_parser.parse(pattern, flags)
            )

    def test_required_texts(self):
        """
        The longest fixed text of a sequence is required, one of the texts of
        every alternative, and nothing from what may be absent.
        """
        self.assertEqual(self._texts(r'<script[^>]*>eval'), ['<script'])
        self.assertEqual(self._texts('a(?:bcd|efg)'), ['bcd', 'efg'])
        self.assertEqual(self._texts('(?:abcd)?x'), None)
        self.assertEqual(self._texts('abcd|x'), None)
        self.assertEqual(self._texts('(?=abcd)x'), ['abcd'])
        self.assertEqual(self._texts('(?!abcd)x'), None)
        self.assertEqual(self._texts('(?:abcd){2,}'), ['abcd'])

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
        self.assertEqual(matcher.required, ['eval'])
        self.assertEqual(matcher.find(None, ['EVAL (x)', 'evl('],
                                      [b'EVAL (x)', b'evl('],
                                      ['eval (x)', 'evl(']),
                         [(1, 0, 0, 6, None, None)])
