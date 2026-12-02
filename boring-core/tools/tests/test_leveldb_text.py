#!/usr/bin/env python3
"""leveldb_text.py: what is in a LevelDB file, for the smokes that look for an
address in one.

Usage:
  python -m unittest boring-core/tools/tests/test_leveldb_text.py -v
"""

import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leveldb_text import leveldb_text, log_text, table_text, unsnap

# The saved tab groups of a test profile after Forget this session, as the
# browser left them on 2026-12-02: three groups with one page each. Snappy put
# a pointer in the middle of the third page's address, so a search of the file
# itself said that Forget had lost it.
TABLE = base64.b64decode(
    "iglsAB4CX210c19zY2hlbWFfZGVzY3JpcHRvcgEBAAUB8D4IAQA/W3NhdmVkX3RhYl9ncm91cC1k"
    "dC0zNzRkOGI4Yy04ZDA5LTRiMDgtODgzNS04NDU1NTBlOGMxZDEBKgANRAwSSAokjjIANBDa+6WW"
    "hYfwFxjVg7GcAQlgIgwSBk1pZGRsZRgCIAE4ARoNEAEg+aaJmQEdqDgAEyxZNGI5NWE1M2QtNjY0"
    "My00YWMzLWE4MjMtNmVkN2NmMTgxYmQzASkFiRgACAESRgokjjIADBCL9Ko6igAoChIEVXNlZBgD"
    "IAANiAj39ZgViKC0ATcwNzc2ZmMzLTNkZTgtNDgzNC1hNGYxLWU1YWMxN2Q4Zjk2ZgEIAAWKGAgB"
    "Eq8BCiSOMwAEEPQxFAD5DQkEKnOaTgGwABonaHR0cDovL2JldGEubG9jYWxob3N0Ojc2NTUvYTQ4"
    "ZjIxOTNkM2M3IiBieiIAsDgBEyyUAWQxZjFjMGMyLWNlZDMtNDM1Mi1hZWRkLTIyMWI5ODNhYzMy"
    "MQEoABHkDI8BCiSOMwAMEP3NoSluAL8t+KAqUwokZWRjZjZiM2EtZjkyYS00MTIxLWFmMDEtN2I2"
    "MTJkNjA4NjZlEHrkAOAxZTA2YzQ3NGQ3NyIAOAEUK7EBZTgxZWVjMS0wMThmLTQ4ZDAtYTQ0My1h"
    "OWQxZWM5ZTI1NGIBHwARwwCsAcOKMwAEEJtRMQSBg0m7BCpwmmsCdsMAYGU4ODgyN2YwY2U4OSId"
    "Rm9yZ2V0IHRlc3QlswAgLh8AIaQAWY42AQQBKwXfQYcARppoAQDxMaJ1migKEgRMYXN0GAEgAm0Q"
    "BP31cZgoACUCd2ViX2FwcHOBLjBEQVRBQkFTRV9NRVRBAQ0EAQINgSAHAAAAAAEAAAABkCYJvQAA"
    "AAABAAAAAMDyobAACQN4Af////////8ApQUAAAAAAQAAAADfuAizqgUItwUXAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAFf7gIskdUfb"
)
PAGES = [b"e88827f0ce89", b"a48f2193d3c7", b"a1e06c474d77"]


def record(kind, data):
    return bytes(4) + len(data).to_bytes(2, "little") + bytes([kind]) + data


class TableTest(unittest.TestCase):
    def test_an_address_the_file_itself_does_not_show_is_found(self):
        self.assertEqual([p in TABLE for p in PAGES], [True, True, False])
        text = leveldb_text("000013.ldb", TABLE)
        self.assertEqual([p in text for p in PAGES], [True] * 3)
        self.assertIn(b"http://beta.localhost:7655/" + PAGES[2], text)

    def test_the_file_itself_is_searched_too(self):
        # What is in the file and in no entry was still written to the disk.
        self.assertTrue(leveldb_text("000013.ldb", TABLE).startswith(TABLE))
        self.assertEqual(leveldb_text("MANIFEST-000001", b"as it is"), b"as it is")

    def test_a_table_that_cannot_be_read_is_never_an_empty_one(self):
        for broken in (
            b"",
            b"no table",
            TABLE[:-1],
            TABLE[:100] + TABLE[-48:],
            b"\xff" * 40 + TABLE[40:],
        ):
            with self.assertRaises(ValueError):
                table_text(broken)


class SnappyTest(unittest.TestCase):
    def test_bytes_as_they_are_and_every_kind_of_pointer(self):
        # "abcd", 4 from 4 back (1 byte), 3 from 2 back (2 bytes), 5 from 1
        # back (4 bytes), which repeats what it is writing.
        data = b"\x10" + b"\x0cabcd" + b"\x01\x04" + b"\x0a\x02\x00"
        data += b"\x13\x01\x00\x00\x00"
        self.assertEqual(unsnap(data), b"abcdabcdcdc" + b"c" * 5)

    def test_a_long_piece_says_its_length_in_bytes_of_its_own(self):
        piece = bytes(range(200))
        self.assertEqual(unsnap(b"\xc8\x01" + b"\xf0\xc7" + piece), piece)

    def test_what_is_not_snappy_is_said(self):
        for broken in (b"\x04\x01\x04", b"\x09\x0cabcd"):
            with self.assertRaises(ValueError):
                unsnap(broken)


class LogTest(unittest.TestCase):
    def test_an_address_cut_at_the_end_of_a_block_is_whole_again(self):
        block = 32768
        first = record(1, b"x" * (block - 7 - 7 - 6))
        log = first + record(2, b"word-o") + record(4, b"ne and more")
        self.assertEqual(len(first) + 7 + 6, block)
        self.assertNotIn(b"word-one", log)
        self.assertIn(b"word-one", log_text(log))
        self.assertIn(b"word-one", leveldb_text("000003.log", log))

    def test_the_empty_end_of_a_block_is_passed_over(self):
        first = record(1, b"x" * (32768 - 7 - 3))
        self.assertIn(b"word", log_text(first + bytes(3) + record(1, b"word")))
        self.assertEqual(log_text(bytes(40000)), b"")


if __name__ == "__main__":
    unittest.main()
