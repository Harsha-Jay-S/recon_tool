"""Cooperative POSIX shutdown for CLI runs."""
from contextlib import contextmanager
import signal


@contextmanager
def shutdown_signal():
    received = None

    def handler(number, frame):
        nonlocal received
        received = received or number

    def current():
        return received

    signals = (signal.SIGINT, signal.SIGTERM)
    previous = {number: signal.signal(number, handler) for number in signals}
    try:
        yield current
    finally:
        for number, prior in previous.items():
            signal.signal(number, prior)
