"""Read a terminal secret only when input echo can be disabled."""

import getpass
import warnings


def read_secret(label):
    with warnings.catch_warnings():
        # getpass warns before attempting the echoing fallback.
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(str(label) + ": ")
        except EOFError:
            raise EOFError("Terminal input closed before reading the password") from None
        except getpass.GetPassWarning:
            raise ValueError("A terminal with hidden input is required for passwords") from None
