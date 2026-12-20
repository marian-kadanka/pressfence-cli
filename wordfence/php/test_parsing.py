import os
import tempfile
import unittest

from .parsing import parse_php_file, PhpState, PhpEvaluationOptions


def evaluate(source: str) -> PhpState:
    """
    @param source PHP code, as a wp-config.php file holds it.
    @return The state after evaluating the code without includes.
    """
    with tempfile.NamedTemporaryFile('w', suffix='.php', delete=False) as file:
        file.write(source)
    try:
        context = parse_php_file(os.fsencode(file.name))
        return context.evaluate(
                options=PhpEvaluationOptions(allow_includes=False)
            )
    finally:
        os.unlink(file.name)


def constant(state: PhpState, name: str):
    """
    @param state The evaluated state.
    @param name  The constant's name.
    @return The constant's value, or None when it is not defined.
    """
    return state.get_constant_value(name.encode(), default_to_name=False)


class TestUnsupportedPhp(unittest.TestCase):

    def test_error_control_operator(self):
        """A call prefixed with @ is read, and what follows it counts."""
        state = evaluate("<?php @ini_set('display_errors', 0);\n"
                         "define('DB_NAME', 'site');")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')

    def test_unknown_function_skips_only_its_statement(self):
        """A call to an unknown function does not stop the file."""
        state = evaluate("<?php set_time_limit(300);\n"
                         "define('DB_NAME', 'site');\n"
                         "$table_prefix = 'wp_';")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')
        self.assertEqual(state.get_variable_value(b'table_prefix'), b'wp_')

    def test_declared_function_is_skipped(self):
        """
        A declared function is skipped with its body; a constant set by
        calling it is left undefined, and the next constants count.
        """
        state = evaluate("<?php function decrypt($value) {\n"
                         "    if ($value) { return 'x'; }\n"
                         "    return \"{$value}\";\n"
                         "}\n"
                         "define('SECRET', decrypt('abc'));\n"
                         "define('DB_NAME', 'site');")
        self.assertIsNone(constant(state, 'SECRET'))
        self.assertEqual(constant(state, 'DB_NAME'), b'site')

    def test_closures_and_arrow_functions_are_skipped(self):
        """
        A statement holding a closure or an arrow function is skipped, and
        the next statements count.
        """
        state = evaluate("<?php $filters = array(\n"
                         "    'a' => fn($x) => array($x, 1),\n"
                         "    'b' => function () use ($y) { return 1; }\n"
                         ");\n"
                         "define('DB_NAME', 'site');")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')

    def test_unparsable_statements_are_skipped(self):
        """
        Statements using syntax the parser lacks are skipped whole: up to
        their semicolon, or past their last block.
        """
        state = evaluate("<?php error_reporting(E_ALL & ~E_NOTICE);\n"
                         "$hosts = ['a', 'b'];\n"
                         "if (isset($_SERVER['HTTPS'])) { $a = [1]; }\n"
                         "else { $a = [2]; }\n"
                         "define('DB_NAME', 'site');")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')

    def test_unparsable_statement_inside_a_block(self):
        """
        An unparsable statement inside a block is skipped alone: the rest of
        the block and the statements after it count.
        """
        state = evaluate("<?php if (!defined('DB_NAME')) {\n"
                         "    $hosts = ['a'];\n"
                         "    define('DB_NAME', 'site');\n"
                         "}\n"
                         "define('DB_USER', 'user');")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')
        self.assertEqual(constant(state, 'DB_USER'), b'user')

    def test_call_left_open_at_the_end_of_the_file(self):
        """A call missing its closing parenthesis is skipped."""
        state = evaluate("<?php define('DB_NAME', 'site');\nini_set('a', 1")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')

    def test_object_access_is_skipped(self):
        """Statements reading a property or calling a method are skipped."""
        state = evaluate("<?php $prefix = $wpdb->prefix;\n"
                         "$app->run(1);\n"
                         "define('DB_NAME', 'site');")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')

    def test_unparsable_statement_before_a_closing_tag(self):
        """A skipped statement ends at a closing PHP tag."""
        state = evaluate("<?php $hosts = ['a'] ?>\n"
                         "<?php define('DB_NAME', 'site');")
        self.assertEqual(constant(state, 'DB_NAME'), b'site')
