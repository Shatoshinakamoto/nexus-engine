"""Cart totals."""


def total(prices, discount=0):
    """Sum of the prices after a discount in percent."""
    if not 0 <= discount <= 100:
        raise ValueError("discount must be 0 to 100")
    return sum(prices) * (100 - discount) / 100


def lines(prices):
    return [f"{p:.3f}" for p in prices]
