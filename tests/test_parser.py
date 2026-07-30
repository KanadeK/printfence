from __future__ import annotations

import unittest

from printfence.parser import parse_line, reprap_checksum


class ParserTests(unittest.TestCase):
    def test_blank_and_comment_lines_are_classified(self) -> None:
        self.assertTrue(parse_line("   \n", 1).is_blank)
        self.assertTrue(parse_line(" ; comment\n", 2).is_comment)

    def test_packed_parameters_and_case_are_parsed(self) -> None:
        result = parse_line("g1x10.5Y-2E12 F600", 4)
        self.assertIsNone(result.error)
        assert result.command is not None
        self.assertEqual(result.command.code, "G1")
        self.assertEqual(result.command.params["X"], 10.5)
        self.assertEqual(result.command.params["Y"], -2.0)
        self.assertEqual(result.command.params["E"], 12.0)
        self.assertEqual(result.command.params["F"], 600.0)

    def test_sequence_and_valid_checksum_are_preserved(self) -> None:
        payload = "N42 G1 X10"
        checksum = reprap_checksum(payload)
        result = parse_line(f"{payload}*{checksum}", 1)
        assert result.command is not None
        self.assertEqual(result.command.sequence, 42)
        self.assertEqual(result.command.checksum, checksum)
        self.assertTrue(result.command.checksum_valid)

    def test_bad_checksum_is_not_repaired(self) -> None:
        result = parse_line("N1 G28*0", 1)
        assert result.command is not None
        self.assertFalse(result.command.checksum_valid)

    def test_non_integer_checksum_is_an_error(self) -> None:
        result = parse_line("N1 G28*nope", 1)
        self.assertIn("integer", result.error or "")

    def test_parenthetical_comments_are_removed(self) -> None:
        result = parse_line("G1 X10 (travel) Y20 ; end", 3)
        assert result.command is not None
        self.assertEqual(result.command.params["X"], 10)
        self.assertEqual(result.command.params["Y"], 20)
        self.assertEqual(result.command.comment, "end")

    def test_unbalanced_parentheses_are_reported(self) -> None:
        result = parse_line("G1 X10 (unfinished", 3)
        self.assertIn("unbalanced parenthetical comment", result.warnings)

    def test_duplicate_parameters_are_preserved_as_ambiguity(self) -> None:
        result = parse_line("G1 X1 X2", 5)
        assert result.command is not None
        self.assertEqual(result.command.params["X"], 2)
        self.assertEqual(result.command.duplicate_params, ("X",))

    def test_bare_axis_flags_are_parsed(self) -> None:
        result = parse_line("G28 X Y", 5)
        assert result.command is not None
        self.assertEqual(result.command.flags, frozenset({"X", "Y"}))

    def test_text_payload_is_retained(self) -> None:
        result = parse_line("M117 Hello printer", 5)
        assert result.command is not None
        self.assertEqual(result.command.unparsed, ("Hello", "printer"))

    def test_decimal_command_is_canonicalized(self) -> None:
        result = parse_line("G038.20 X1", 5)
        assert result.command is not None
        self.assertEqual(result.command.code, "G38.2")

    def test_unknown_active_line_is_an_error(self) -> None:
        result = parse_line("%binary-looking", 7)
        self.assertIsNotNone(result.error)


if __name__ == "__main__":
    unittest.main()
