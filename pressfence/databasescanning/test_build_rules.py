import importlib.util
import os
import re
import sys
import unittest
from typing import List
from unittest import mock

# scripts/build-db-scan-rules.py is a script rather than a module of the
# package, so it is loaded from its path; loading it downloads nothing.
SCRIPT = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        '..', '..', 'scripts', 'build-db-scan-rules.py'
    )
# Installed packages and package builds hold the package without scripts/.
if not os.path.exists(SCRIPT):
    raise unittest.SkipTest(f'{SCRIPT} is not present')
spec = importlib.util.spec_from_file_location('build_db_scan_rules', SCRIPT)
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


def pattern(kind: str, value: str, severity: str = 'Failure', **arguments):
    """
    @param kind      'regex', 'text' or 'hex', as Pattern takes it.
    @param value     The pattern in the form kind names.
    @param severity  build.FAILURE or build.WARNING.
    @param arguments Other arguments of Pattern: exceptions, option_name.
    @return A pattern from a made-up source.
    """
    return build.Pattern('Test', 'Test pattern', severity, kind, value,
                         **arguments)


def matches(regex: str, text: str) -> bool:
    """
    @param regex A PHP preg pattern with delimiters and modifiers.
    @param text  The text to search.
    @return Whether Python's re finds the pattern in the text; the patterns
            tested here mean the same in Python as in MySQL.
    """
    end = regex.rindex(regex[0])
    flags = re.IGNORECASE if 'i' in regex[end + 1:] else 0
    return re.search(regex[1:end], text, flags) is not None


class TestExcludeEmptyCalls(unittest.TestCase):

    def test_text_call_becomes_regex(self):
        """A call given as text stops matching with empty parentheses."""
        call = pattern('text', 'eval(')
        build.exclude_empty_calls(call)
        self.assertEqual(call.kind, 'regex')
        self.assertFalse(matches(call.value, "eval()'d code on line 3"))
        self.assertFalse(matches(call.value, 'eval( )'))
        self.assertTrue(matches(call.value, "eval($_POST['x'])"))
        self.assertTrue(matches(call.value, 'EVAL($x)'))

    def test_function_definition_stays_text(self):
        """A function definition is not a call and keeps its text form."""
        definition = pattern('text', 'function systemLoad(')
        build.exclude_empty_calls(definition)
        self.assertEqual(definition.kind, 'text')
        self.assertEqual(definition.value, 'function systemLoad(')

    def test_each_alternative_call(self):
        """Every call ending an alternative of a regex gets the exclusion."""
        calls = pattern('regex', r'/\b(?:exec\(|passthru\()/i')
        build.exclude_empty_calls(calls)
        self.assertFalse(matches(calls.value, 'exec() and passthru()'))
        self.assertTrue(matches(calls.value, 'passthru($command)'))
        self.assertTrue(matches(calls.value, 'exec($command)'))

    def test_call_in_the_middle_is_left_alone(self):
        """A parenthesis followed by more of the pattern is unchanged."""
        value = r'/base64_decode\(\$_POST/i'
        call = pattern('regex', value)
        build.exclude_empty_calls(call)
        self.assertEqual(call.value, value)


class TestExcludeWordPressEmbeds(unittest.TestCase):

    # A post from another site, as WordPress stores its embed.
    EMBED = '<iframe class="wp-embedded-content" sandbox="allow-scripts" ' \
        'security="restricted" style="position: absolute; visibility: ' \
        'hidden;" title="A post" src="https://blog.example.org/a-post/' \
        'embed/#?secret=Ab12Cd34Ef" data-secret="Ab12Cd34Ef" width="600" ' \
        'height="338"></iframe>'

    def _hidden_iframe(self) -> str:
        """
        @return A hidden-iframe pattern with the WordPress embed exclusion.
        """
        hidden = pattern('regex', r'/<iframe[^>]*visibility:\s*hidden/i')
        build.exclude_wordpress_embeds(hidden)
        return hidden.value

    def test_embed_is_left_alone(self):
        """WordPress's own hidden embed no longer matches."""
        self.assertFalse(matches(self._hidden_iframe(), self.EMBED))

    def test_embed_in_json_is_left_alone(self):
        """The embed with JSON-escaped quotes, as page builders store it."""
        escaped = self.EMBED.replace('"', '\\"').replace('/', '\\/')
        self.assertFalse(matches(self._hidden_iframe(), escaped))

    def test_imitations_still_match(self):
        """An iframe lacking any of the embed's attributes still matches."""
        imitations = {
                'class only': '<iframe class="wp-embedded-content" '
                              'style="visibility:hidden" '
                              'src="https://evil.example/"></iframe>',
                'no sandbox': self.EMBED.replace(
                    ' sandbox="allow-scripts"', ''
                ),
                'no secret': self.EMBED.replace('#?secret=Ab12Cd34Ef', ''),
                'no data-secret': self.EMBED.replace(
                    ' data-secret="Ab12Cd34Ef"', ''
                )
            }
        for name, iframe in imitations.items():
            with self.subTest(name):
                self.assertTrue(matches(self._hidden_iframe(), iframe))

    def test_other_patterns_are_unchanged(self):
        """A pattern without an iframe tag is not touched."""
        script = pattern('regex', r'/<script[^>]*src=/i')
        build.exclude_wordpress_embeds(script)
        self.assertEqual(script.value, r'/<script[^>]*src=/i')


class TestRuleMatch(unittest.TestCase):

    def test_regex_modifiers_become_flags(self):
        """The modifiers i, m, s and x are kept as flags for re."""
        self.assertEqual(
                build.php_regex('#a.b#siu'),
                {'pattern': 'a.b', 'flags': 'is'}
            )

    def test_no_flags_without_modifiers(self):
        """A pattern without those modifiers has no flags."""
        self.assertEqual(build.php_regex('/a/'), {'pattern': 'a'})

    def test_ungreedy_modifier_makes_quantifiers_lazy(self):
        """re has no U modifier, so + and * become lazy instead."""
        self.assertEqual(
                build.php_regex(r'/a+b*c+?\+/U'),
                {'pattern': r'a+?b*?c+?\+'}
            )

    def test_bracket_delimiters(self):
        """A pattern delimited by brackets ends at the closing bracket."""
        self.assertEqual(
                build.php_regex('{a/b}i'),
                {'pattern': 'a/b', 'flags': 'i'}
            )

    def test_text_is_matched_literally_and_without_case(self):
        """A text pattern becomes an escaped, case-insensitive regex."""
        match = build.rule_match(pattern('text', 'eval(x.y'))
        self.assertEqual(match['kind'], 'regex')
        self.assertEqual(match['flags'], 'i')
        self.assertTrue(re.search(match['pattern'], 'EVAL(X.Y', re.I))
        self.assertFalse(re.search(match['pattern'], 'eval(xzy', re.I))

    def test_bytes_match_any_value_with_case(self):
        """A bytes pattern matches any of its values, case-sensitively."""
        match = build.rule_match(pattern('bytes', ['ab', 'C+']))
        self.assertEqual(match, {'kind': 'regex', 'pattern': r'ab|C\+'})

    def test_hex_signature_is_kept(self):
        """A hex signature is kept for db-scan to compare byte for byte."""
        self.assertEqual(
                build.rule_match(pattern('hex', '6162*6364')),
                {'kind': 'hex', 'pattern': '6162*6364'}
            )

    def test_exceptions_and_option_name(self):
        """Exceptions and an option name pattern come with their flags."""
        self.assertEqual(
                build.rule_match(pattern(
                    'regex', '/a/', exceptions=['/b/i'],
                    option_name='/^c$/'
                )),
                {
                    'kind': 'regex',
                    'pattern': 'a',
                    'unless': [{'pattern': 'b', 'flags': 'i'}],
                    'option_name': {'pattern': '^c$'}
                }
            )


class TestRules(unittest.TestCase):

    def test_one_rule_per_pattern(self):
        """A pattern becomes one rule, which names no table."""
        rules = list(build.rules([pattern('text', 'abc')]))
        self.assertEqual(len(rules), 1)
        self.assertNotIn('tables', rules[0])
        self.assertEqual(rules[0]['pattern'], 'abc')
        self.assertEqual(
                (rules[0]['severity'], rules[0]['description'],
                 rules[0]['source']),
                ('failure', 'Test pattern', 'Test')
            )

    def test_list_values_are_deduplicated(self):
        """A pattern whose value is a list builds rules like any other."""
        rules = list(build.rules([
                pattern('bytes', ['ab']),
                pattern('bytes', ['ab'])
            ]))
        self.assertEqual(len(rules), 1)

    def test_duplicates_are_dropped(self):
        """The same pattern from two sources gives one set of rules."""
        rules = list(build.rules([
                pattern('text', 'abc'),
                pattern('text', 'abc')
            ]))
        self.assertEqual(len(rules), 1)

    def test_registry_gives_ids_versions_and_order(self):
        """
        Each rule gets the ID, version and generality of its registry entry,
        failures first and specific rules before general ones, and no
        fingerprint is written.
        """
        built = list(build.rules([
                build.Pattern('Test', name, severity, 'text', name)
                for name, severity in (
                    ('a', build.WARNING), ('b', build.FAILURE),
                    ('c', build.WARNING), ('d', build.FAILURE)
                )
            ]))
        general = {'a': False, 'b': True, 'c': False, 'd': False}
        registry = {
                rule['id']: (
                    f'test-{rule["id"][1]}', 2, rule['fingerprint'],
                    general[rule['id'][1]]
                )
                for rule in built
            }
        rules = build.assign_ids(built, registry)
        self.assertEqual(
                [(rule['id'], rule['version'], rule['general'])
                 for rule in rules],
                [('test-d', 2, False), ('test-b', 2, True),
                 ('test-a', 2, False), ('test-c', 2, False)]
            )
        self.assertNotIn('fingerprint', rules[0])

    def test_rule_without_entry_stops_the_build(self):
        """A rule the registry does not name stops the build."""
        with self.assertRaises(SystemExit) as stopped:
            build.assign_ids(list(build.rules([pattern('text', 'abc')])), {})
        self.assertIn("('test-test-pattern', 1, ", str(stopped.exception))

    def test_unclassified_rule_stops_the_build(self):
        """An entry that does not say whether its rule is general stops it."""
        built = list(build.rules([pattern('text', 'abc')]))
        registry = {
                built[0]['id']: ('test-pattern', 1, built[0]['fingerprint'],
                                 None)
            }
        with self.assertRaises(SystemExit) as stopped:
            build.assign_ids(built, registry)
        self.assertIn('Not classified: test-pattern', str(stopped.exception))

    def test_changed_rule_stops_the_build(self):
        """
        A rule whose pattern or severity changed since its entry was written
        stops the build, until the entry is confirmed.
        """
        built = list(build.rules([pattern('text', 'abc')]))
        registry = {
                built[0]['id']: (
                    'test-pattern', 1, built[0]['fingerprint'], False
                )
            }
        for changed in (pattern('text', 'abd'),
                        pattern('text', 'abc', build.WARNING)):
            with self.assertRaises(SystemExit) as stopped:
                build.assign_ids(list(build.rules([changed])), registry)
            self.assertIn('Changed: test-pattern', str(stopped.exception))

    def test_rewritten_pattern_changed_upstream_stops_the_build(self):
        """
        A collection's pattern this tool rewrites is replaced while the
        collection publishes it as it was; once the collection changes it,
        the build stops.
        """
        self.assertEqual(build.rewrite('/a/i', '/a/i', '/b/i', 'Test'), '/b/i')
        with self.assertRaises(RuntimeError) as stopped:
            build.rewrite('/a+/i', '/a/i', '/b/i', 'Test')
        self.assertIn('Test changed its pattern /a/i', str(stopped.exception))

    def test_two_rules_with_one_id_stop_the_build(self):
        """Two registry entries giving one ID stop the build."""
        built = list(build.rules([
                pattern('text', 'abc'),
                build.Pattern('Test', 'Other', build.FAILURE, 'text', 'abd')
            ]))
        registry = {
                rule['id']: ('test-pattern', 1, rule['fingerprint'], False)
                for rule in built
            }
        with self.assertRaises(SystemExit) as stopped:
            build.assign_ids(built, registry)
        self.assertIn('test-pattern is given twice', str(stopped.exception))


class TestAtomicGroups(unittest.TestCase):

    def assert_same_matches(self, body: str, texts: List[str]) -> str:
        """
        @param body  A regular expression with atomic groups.
        @param texts Texts to search with the expression and its rewrite.
        @return The rewrite, after checking that it has no atomic group and
                that, where re supports atomic groups, both find the same
                match in each text.
        """
        rewritten = build.without_atomic_groups(body)
        self.assertNotIn('(?>', rewritten)
        compiled = re.compile(rewritten)
        if sys.version_info >= (3, 11):
            original = re.compile(body)
            for text in texts:
                with self.subTest(text=text):
                    expected = original.search(text)
                    found = compiled.search(text)
                    self.assertEqual(
                            expected.span() if expected else None,
                            found.span() if found else None
                        )
        return rewritten

    def test_no_backtracking_into_the_group(self):
        """(?>a*)a takes every a and gives none back, so it never matches."""
        rewritten = self.assert_same_matches('(?>a*)a', ['aaa', 'a', ''])
        self.assertIsNone(re.search(rewritten, 'aaa'))
        self.assertIsNotNone(re.search(build.without_atomic_groups(
                '(?>a+)b'
            ), 'aaab'))

    def test_later_backreferences_are_renumbered(self):
        """\\2 still names (c) once the rewrite adds a group before it."""
        rewritten = self.assert_same_matches(
                '(a)(?>b)(c)\\2\\1', ['abcca', 'abcba']
            )
        self.assertIsNotNone(re.search(rewritten, 'abcca'))
        self.assertIsNone(re.search(rewritten, 'abcba'))

    def test_nested_groups(self):
        """An atomic group inside another is rewritten as well."""
        self.assert_same_matches('x(?>a(?>b+)c)', ['xabbc', 'xac', 'xabb'])

    def test_escaped_and_bracketed_parentheses_are_left_alone(self):
        """\\(?> and [(?>] are not atomic groups."""
        self.assertEqual(build.without_atomic_groups('\\(?>a'), '\\(?>a')
        self.assertEqual(build.without_atomic_groups('[(?>]a'), '[(?>]a')
        self.assertEqual(
                build.without_atomic_groups('[]()](?>b)'),
                '[]()](?:(?=(?P<atomic1>b))(?P=atomic1))'
            )

    def test_exploit_scanner_preg_replace_pattern(self):
        """
        The Exploit Scanner pattern for preg_replace's e modifier finds the
        same calls after the rewrite.
        """
        body = (
                'preg_replace\\s*\\(\\s*(["\'])(.).*(?<!\\\\)(?>\\\\\\\\)*'
                '\\2([a-z]|\\\\x[0-9]{2})*(e|\\\\x65)([a-z]|\\\\x[0-9]{2})*'
                '\\1'
            )
        regex = build.php_regex(f'#{body}#')
        self.assertEqual(regex['pattern'], build.without_atomic_groups(body))
        self.assert_same_matches(body, [
                "preg_replace('/a/e', $b, $c)",
                "preg_replace('/a/i', $b, $c)",
                'preg_replace("/a\\\\\\\\/e", $b, $c)',
                "preg_replace('#a#\\x65', $b, $c)"
            ])
        self.assertIsNotNone(
                re.search(regex['pattern'], "preg_replace('/a/e', $b, $c)")
            )
        self.assertIsNone(
                re.search(regex['pattern'], "preg_replace('/a/i', $b, $c)")
            )


class TestAllowComments(unittest.TestCase):

    def commented(self, value: str, languages: tuple) -> build.Pattern:
        """
        @param value     A PHP preg pattern.
        @param languages The languages of the code the rule reads.
        @return The pattern, after allow_comments(), for a rule reading
                code in those languages.
        """
        made = pattern('regex', value)
        with mock.patch.dict(build.RULE_REGISTRY, {
                    ('Test', 'Test pattern'): ('test-pattern', 1, '', False)
                }), mock.patch.dict(build.CODE_LANGUAGES, {
                    'test-pattern': languages
                }):
            build.allow_comments(made)
        return made

    def test_javascript_comments_where_spaces_go(self):
        """
        A JavaScript rule takes a /* */ comment, a // or <!-- or --> comment
        running to the end of its line, and U+FEFF wherever it takes a
        space; not a line comment the match would end inside.
        """
        made = self.commented(r'/\beval\s*\(/i', ('js',))
        for text in ('eval/**/(', 'eval/* a */ (', 'eval//a\n(',
                     'eval<!--a\n(', 'eval\n-->a\n(', 'eval\ufeff(',
                     'eval//a\u2028('):
            with self.subTest(text=text):
                self.assertTrue(matches(made.value, text))
        for text in ('eval // a (', 'eval /* a (', 'eval#a\n('):
            with self.subTest(text=text):
                self.assertFalse(matches(made.value, text))
        self.assertEqual(made.uncommented, r'/\beval\s*\(/i')

    def test_php_sql_and_css_comments(self):
        """
        PHP takes # comments but not #[, which starts an attribute; a rule
        reading SQL does not take /*! */, which MySQL runs, and takes -- only
        before a space; CSS takes only /* */.
        """
        php = self.commented(r'/\bexec\s*\(/i', ('php',))
        self.assertTrue(matches(php.value, 'exec # a\n('))
        self.assertFalse(matches(php.value, 'exec #[a]\n('))
        sql = self.commented(r'/DROP\s+TABLE/i', ('php', 'sql'))
        self.assertTrue(matches(sql.value, 'DROP/**/TABLE'))
        self.assertTrue(matches(sql.value, 'DROP -- a\nTABLE'))
        self.assertFalse(matches(sql.value, 'DROP/*!a*/TABLE'))
        self.assertFalse(matches(sql.value, 'DROP--a\nTABLE'))
        css = self.commented(r'/display\s*:\s*none/i', ('css',))
        self.assertTrue(matches(css.value, 'display:/**/none'))
        self.assertFalse(matches(css.value, 'display://a\nnone'))

    def test_name_called_takes_comments_before_its_parenthesis(self):
        """A name followed at once by ( takes a comment before the (."""
        made = self.commented(r'/systemLoad\(/i', ('js',))
        self.assertTrue(matches(made.value, 'systemLoad /**/ (a)'))

    def test_classes_and_escaped_backslashes_are_left_alone(self):
        r"""
        \s inside a character class, and an escaped backslash followed by
        s, are kept as they are.
        """
        made = self.commented(r'/a[\s\]]b\\s/', ('js',))
        self.assertEqual(made.value, r'/a[\s\]]b\\s/')
        self.assertIsNone(made.uncommented)

    def test_rules_reading_no_code_are_left_alone(self):
        """A rule CODE_LANGUAGES does not list keeps its pattern."""
        made = pattern('regex', r'/a\s+b/')
        build.allow_comments(made)
        self.assertEqual(made.value, r'/a\s+b/')

    def test_samples_built_from_the_pattern_without_comments(self):
        """
        A rule is left out as covered only on texts built from its pattern
        before comments were allowed: the comments' alternatives would
        otherwise use up the sample texts before <?= is reached.
        """
        backdoor = self.commented(
                r'/<\?(?:php|=)\s*(?:eval|assert|base64_decode|shell_exec|'
                r'system|exec|passthru|gzinflate|gzdecode|'
                r'preg_replace\s*\(.*\/e)/i', ('php',)
            )
        backdoor.severity = build.FAILURE
        built = list(build.rules([
                backdoor,
                build.Pattern('Test', 'Wider', build.FAILURE, 'regex',
                              r'/<\?php/i')
            ]))
        kept, dropped = build.drop_covered(built)
        self.assertEqual(dropped, [])
        self.assertEqual(len(kept), 2)


class TestDropCovered(unittest.TestCase):

    def build(self, *patterns) -> tuple:
        """
        @param patterns (name, severity, kind, value) of each pattern,
                        optionally followed by an option_name pattern.
        @return The names of the rules kept and of those left out.
        """
        built = list(build.rules([
                build.Pattern(
                    'Test', name, severity, kind, value,
                    option_name=extra[0] if extra else None
                )
                for name, severity, kind, value, *extra in patterns
            ]))
        kept, dropped = build.drop_covered(built)
        for _rule, cover in dropped:
            self.assertIn(cover, kept)
        return (
                sorted(rule['description'] for rule in kept),
                sorted(rule['description'] for rule, _cover in dropped)
            )

    def test_rule_covered_by_a_wider_rule_is_left_out(self):
        """'buy cialis' is left out where '/cialis/i' is as severe."""
        kept, dropped = self.build(
                ('pharma', build.WARNING, 'text', 'buy cialis'),
                ('spam', build.WARNING, 'regex', '/cialis/i')
            )
        self.assertEqual(kept, ['spam'])
        self.assertEqual(dropped, ['pharma'])

    def test_rule_anchored_to_a_whole_value_covers_nothing(self):
        """
        '^str_rot13$' matches the text 'str_rot13' but not the same word in a
        sentence, so it does not stand in for '/str_rot13/i'.
        """
        kept, dropped = self.build(
                ('word', build.WARNING, 'regex', '/str_rot13/i'),
                ('value', build.FAILURE, 'regex', '/^\\s*str_rot13\\s*$/i')
            )
        self.assertEqual(dropped, [])

    def test_less_severe_rule_covers_nothing(self):
        """A warning never stands in for a failure."""
        kept, dropped = self.build(
                ('pharma', build.FAILURE, 'text', 'buy cialis'),
                ('spam', build.WARNING, 'regex', '/cialis/i')
            )
        self.assertEqual(dropped, [])

    def test_one_of_equal_rules_is_kept(self):
        """Of two rules matching the same texts, one is left out."""
        kept, dropped = self.build(
                ('first', build.FAILURE, 'text', 'abc'),
                ('second', build.FAILURE, 'regex', '/abc/i')
            )
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(dropped), 1)

    def test_rule_is_left_out_only_for_a_kept_rule(self):
        """
        'y' covers 'xyz' and 'y(?!z)' covers 'y' but not 'xyz': 'xyz' stays
        unless the rule covering it is kept.
        """
        self.build(
                ('xyz', build.FAILURE, 'regex', '/xyz/'),
                ('y', build.FAILURE, 'regex', '/y/'),
                ('y-not-z', build.FAILURE, 'regex', '/y(?!z)/')
            )

    def test_rule_without_texts_is_never_left_out(self):
        """
        No text can be built for '(?<=a)b', since a lookbehind adds none, so
        nothing is known to cover it.
        """
        kept, dropped = self.build(
                ('behind', build.WARNING, 'regex', '/(?<=a)b/'),
                ('b', build.WARNING, 'regex', '/b/')
            )
        self.assertEqual(dropped, [])

    def test_option_name_rules_are_never_left_out(self):
        """A rule limited to some option names covers and loses nothing."""
        kept, dropped = self.build(
                ('named', build.WARNING, 'text', 'buy cialis', '/^widget_/'),
                ('spam', build.WARNING, 'regex', '/cialis/i')
            )
        self.assertEqual(dropped, [])
        kept, dropped = self.build(
                ('pharma', build.WARNING, 'text', 'buy cialis'),
                ('named', build.WARNING, 'regex', '/cialis/i', '/^widget_/')
            )
        self.assertEqual(dropped, [])

    def test_texts_of_alternatives_hex_and_atomic_groups(self):
        """
        Texts are built for each alternative, from a hex signature, and for
        a rewritten atomic group, and the rule itself matches each of them.
        """
        rules = list(build.rules([
                build.Pattern('Test', 'alt', build.FAILURE, 'regex',
                              '/a(?:bb|cc)d/'),
                build.Pattern('Test', 'hex', build.FAILURE, 'hex', '616263'),
                build.Pattern('Test', 'atomic', build.FAILURE, 'regex',
                              '/(?>x+)y/')
            ]))
        texts = {rule['description']: build.sample_texts(rule)
                 for rule in rules}
        self.assertEqual(texts['alt'], ['abbd', 'accd'])
        self.assertEqual(texts['hex'], ['abc'])
        self.assertEqual(texts['atomic'], ['xy'])
