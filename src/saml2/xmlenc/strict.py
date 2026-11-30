"""Compatibility import path for the strict XML Encryption receiver.

The implementation lives in :mod:`saml2.strict_decrypt` so it can be used
without importing the generated XML Encryption data classes.
"""

from saml2.strict_decrypt import *  # noqa: F401,F403
