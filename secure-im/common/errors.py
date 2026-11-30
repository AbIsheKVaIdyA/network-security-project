"""Protocol failures that callers treat as a silent drop."""


class ProtocolError(Exception):
    """A value the protocol rejects. Callers close or ignore it. They send no error."""
