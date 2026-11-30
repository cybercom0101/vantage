"""Input adapters: each converts one tool's output into the normalized schema.

Every adapter either returns a partial Evidence or raises AdapterError with a
clear message. Adapters never guess at an unrecognised format; they refuse it.
"""


class AdapterError(ValueError):
    """Raised when input does not match the format an adapter expects."""
