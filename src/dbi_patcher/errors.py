"""Project-specific exceptions."""


class DataError(ValueError):
    """Raised when an input file or discovered binary structure is invalid."""


class InvalidAddressError(ValueError):
    """Raised when an encoded branch or patch address is out of range."""

    def __init__(self, address: int, message: str) -> None:
        super().__init__(f"{message}: 0x{address:x}")
        self.address = address
