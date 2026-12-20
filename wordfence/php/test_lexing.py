import io
import unittest

from .lexing import Lexer

SOURCE = (b"<?php\n"
          b"define( 'DB_NAME',   'site' );\n"
          b"$table_prefix   =   'wp_';\n")


def token_values(chunk_size: int):
    """
    @param chunk_size How many bytes the lexer reads from the source at once.
    @return The values of the tokens the lexer splits SOURCE into.
    """
    lexer = Lexer(io.BytesIO(SOURCE), chunk_size)
    values = []
    while (token := lexer.get_next_token()) is not None:
        values.append(token.value)
    return values


class TestChunks(unittest.TestCase):

    def test_tokens_do_not_depend_on_chunk_boundaries(self):
        """
        Every chunk size splits the source into the same tokens, so a token
        read across the end of a chunk keeps its text.
        """
        expected = token_values(len(SOURCE))
        self.assertEqual(b''.join(expected), SOURCE)
        for chunk_size in range(1, 20):
            with self.subTest(chunk_size=chunk_size):
                self.assertEqual(token_values(chunk_size), expected)
