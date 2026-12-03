"""Shared PQS errors. Owned by L02 (packages/py/)."""


class PQSError(Exception):
    """Base class for every PQS error."""


class NotImplementedYet(PQSError, NotImplementedError):
    """Raised by every stub until its loop implements it."""

    def __init__(self, what: str) -> None:
        super().__init__(f"pqs: {what} is not implemented yet")


class OpenError(PQSError):
    """The single error open() raises, whatever failed (spec/envelope.md section 3)."""


class VerifyError(PQSError):
    """The single error verify()/check() raise (spec/envelope.md section 5, spec/tokens.md)."""
