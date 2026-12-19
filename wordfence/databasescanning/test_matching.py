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

    def _match(self, rules, rows, table='posts', hosts='www\\.example\\.test'):
        """
        @param rules (ID, match) of the table's rules in ID order.
        @param rows  (name, content values) of each row.
        @return The ID match_rows() gives each row.
        """
        matching.initialize({table: rules}, hosts)
        return [
                match[0] if match is not None else None
                for match in matching.match_rows(table, rows)
            ]

    def test_first_rule_in_order_wins(self):
        """A row matching two rules comes under the first one."""
        self.assertEqual(
                self._match(
                    [(1, regex('eval')), (2, regex('atob'))],
                    [(None, ['eval(atob(x))']), (None, ['atob(x)']),
                     (None, ['plain'])]
                ),
                [1, 2, None]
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
        rule = regex('remote', unless=[{'pattern': 'wordpress\\.org'}])
        self.assertEqual(
                self._match(
                    [(1, rule)],
                    [(None, ['remote api.wordpress.org']),
                     (None, ['remote api.wordpress.org', 'remote x'])]
                ),
                [None, 1]
            )

    def test_option_name(self):
        """A rule with option_name matches only options of such a name."""
        rule = regex('<', option_name={'pattern': '^(?:siteurl|home)$'})
        self.assertEqual(
                self._match(
                    [(1, rule)],
                    [('siteurl', ['https://a.test/<x']),
                     ('blogname', ['<b>Shop</b>'])],
                    table='options'
                ),
                [1, None]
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
        matching.initialize({'posts': [(1, regex('ev+al'))]}, '(?!)')
        self.assertEqual(
                matching.match_rows('posts', [(None, ['x', 'an evval'])]),
                [(1, 1, 3, 8)]
            )

    def test_hex_match_position_in_text(self):
        """A hex match's place is given in characters, not bytes."""
        matching.initialize(
                {'posts': [(1, {'kind': 'hex', 'pattern': '6162*6364'})]},
                '(?!)'
            )
        self.assertEqual(
                matching.match_rows('posts', [(None, ['áá ab xx cd'])]),
                [(1, 0, 3, 11)]
            )
