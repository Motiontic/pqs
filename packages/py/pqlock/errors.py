"""Shared PQL errors. Owned by L02 (packages/py/)."""


class PQLError(Exception):
    """Base class for every PQL error."""


class NotImplementedYet(PQLError, NotImplementedError):
    """Raised by every stub until its loop implements it."""

    def __init__(self, what: str) -> None:
        super().__init__(f"pql: {what} is not implemented yet")


class OpenError(PQLError):
    """The single error open() raises, whatever failed (spec/envelope.md section 3)."""


class VerifyError(PQLError):
    """The single error verify()/check() raise (spec/envelope.md section 5, spec/tokens.md)."""


class KeysetError(PQLError):
    """A keyset file is invalid, or a keyset cannot be used for the requested operation
    (wrong purpose, no secret for the primary key, unknown kid, retiring the primary...)."""


class PolicyError(PQLError):
    """A pql.policy.yaml file is invalid or asks for something this build cannot do."""
