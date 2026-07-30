from __future__ import annotations

import random
import string
import unittest

from printfence.parser import parse_line


class ParserRobustnessTests(unittest.TestCase):
    def test_seeded_arbitrary_text_never_crashes_parser(self) -> None:
        generator = random.Random(20260730)
        alphabet = string.ascii_letters + string.digits + " .;()*+-_/<>{}\t"
        for line_number in range(1, 1001):
            length = generator.randrange(0, 160)
            value = "".join(generator.choice(alphabet) for _ in range(length))
            result = parse_line(value, line_number)
            self.assertTrue(
                result.command is not None
                or result.error is not None
                or result.is_blank
                or result.is_comment
            )


if __name__ == "__main__":
    unittest.main()
