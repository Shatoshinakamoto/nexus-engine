"""Pricing of the fixture shop (NTI-82 test data; never run)."""


def apply_discount(price, pct):
    """Returns the price after a percentage discount."""
    return round(price * (100 - pct) / 100, 2)
