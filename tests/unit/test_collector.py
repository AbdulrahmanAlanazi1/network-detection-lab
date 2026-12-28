"""The collector must answer DNS correctly and survive broken packets."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "lab" / "collector" / "collector.py"
spec = importlib.util.spec_from_file_location("collector", SCRIPT)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

NAME = b"\x03abc\x03lab\x00"
HEADER = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
A_QUESTION = HEADER + NAME + b"\x00\x01\x00\x01"
TXT_QUESTION = HEADER + NAME + b"\x00\x10\x00\x01"


def test_address_question_gets_the_fake_address():
    reply = collector.dns_answer(A_QUESTION)
    assert reply[:2] == b"\x12\x34"  # same id
    assert reply[6:8] == b"\x00\x01"  # one answer
    assert reply.endswith(collector.ANSWER_ADDRESS)


def test_other_questions_get_an_empty_answer():
    reply = collector.dns_answer(TXT_QUESTION)
    assert reply[6:8] == b"\x00\x00"
    assert reply.endswith(NAME + b"\x00\x10\x00\x01")


@pytest.mark.parametrize(
    "packet",
    [b"", HEADER, A_QUESTION[:-1], HEADER + b"\xc0\x0c\x00\x01\x00\x01"],
)
def test_broken_packets_are_ignored(packet):
    assert collector.dns_answer(packet) is None
