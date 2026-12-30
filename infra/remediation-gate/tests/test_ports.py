"""The ports on which the gate stops and starts a program."""

import socket
import unittest
from unittest import mock

from gate import authority


class FreePort(unittest.TestCase):
    def setUp(self):
        authority.GIVEN.clear()

    def test_the_system_gives_it_to_nobody_else(self):
        given = [authority.free_port() for _ in range(200)]
        self.assertEqual([], [p for p in given if not 22000 <= p < 32000])
        self.assertEqual(len(given), len(set(given)))

    def test_one_that_is_taken_or_already_given_is_left_out(self):
        first, second = authority.free_port(), authority.free_port()
        with socket.create_server(("127.0.0.1", second)):
            third = next(p for p in range(31999, 22000, -1) if p not in (first, second) and self.free(p))
            with mock.patch("random.sample", return_value=[first, second, third]):
                self.assertEqual(third, authority.free_port())
            with mock.patch("random.sample", return_value=[first, second]), self.assertRaises(RuntimeError):
                authority.free_port()

    @staticmethod
    def free(port: int) -> bool:
        try:
            socket.create_server(("127.0.0.1", port)).close()
            return True
        except OSError:
            return False


if __name__ == "__main__":
    unittest.main()
