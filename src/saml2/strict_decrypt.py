"""Policy driven, fail-closed decryption of SAML ``EncryptedAssertion`` elements.

The regular PySAML2 decryption helpers are convenient, but they delegate key
selection and decryption to an XML security library.  That means the caller
cannot easily state (and enforce) which key transport algorithm, content
encryption algorithm, private key and ``Recipient`` are acceptable for a
particular response.

This module deliberately performs the XML Encryption processing in Python so
that every reference is resolved locally and every algorithm is checked before
the private key is invoked.  Decryption is only one part of the contract: the
caller must still run the normal signature, issuer, audience, time and
``SubjectConfirmation`` checks on the returned assertions.  :mod:`saml2.response`
does this when a :class:`StrictDecryptionConfig` is supplied.

The following rules are enforced:

* ``KeyInfo`` is never resolved through ``RetrievalMethod`` or any other URI.
* ``CipherReference`` (external ciphertext) is not accepted.
* ``ReferenceList`` entries must be local ``#id`` references and must point at
  an element of the expected type in the same response.
* IDs are unique across the whole response.
* An ``EncryptedKey`` is only used for an ``EncryptedData`` when it is embedded
  in that element, or when its ``ReferenceList`` explicitly references it.
* The key transport/content encryption algorithm pair is from the configured
  allow-list.  There is no retry with a different algorithm.
* The configured ``Recipient`` and candidate private key identifier must match
  before the private key operation is attempted.
* Exactly one assertion is produced per encrypted assertion and the total
  assertion count must match the configured value.

Decrypted XML and key material are never written to logs.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import logging
import xml.etree.ElementTree as StdElementTree
from dataclasses import dataclass
from dataclasses import field
from typing import Dict
from typing import List
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Set
from typing import Tuple
from typing import Union

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding as asymmetric_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers import modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import defusedxml.ElementTree as DefusedElementTree
from defusedxml.common import DefusedXmlException

from saml2 import SAMLError
from saml2 import saml


try:  # cryptography moved 3DES to the decrepit namespace.
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # pragma: no cover - older cryptography
    TripleDES = algorithms.TripleDES


logger = logging.getLogger(__name__)


__all__ = [
    "AES128_CBC",
    "AES128_GCM",
    "AES192_CBC",
    "AES192_GCM",
    "AES256_CBC",
    "AES256_GCM",
    "AlgorithmCombination",
    "AlgorithmPair",
    "AlgorithmNotAllowedError",
    "AmbiguousKeyError",
    "AssertionCountError",
    "CandidateKey",
    "DS_NAMESPACE",
    "DecryptedAssertion",
    "DecryptedContentError",
    "DecryptionFailed",
    "DecryptionKey",
    "DuplicateId",
    "DuplicateIdError",
    "ExternalUriError",
    "ExternalReferenceError",
    "KeyIdentifierMismatchError",
    "KeyResolutionError",
    "MalformedEncryptedElement",
    "RSA_1_5",
    "RSA_OAEP",
    "RSA_OAEP_MGF1P",
    "RecipientMismatch",
    "RecipientMismatchError",
    "ReferenceMismatchError",
    "SAML_NAMESPACE",
    "StrictDecryptConfig",
    "StrictDecryptResult",
    "StrictDecryptionConfig",
    "StrictDecryptionConfigurationError",
    "StrictDecryptionError",
    "StrictDecryptionFailed",
    "StrictDecryptionPolicy",
    "StrictDecryptionReceiver",
    "StrictDecryptionResult",
    "StrictEncryptedAssertionReceiver",
    "TRIPLE_DES_CBC",
    "UnknownKeyError",
    "UnsupportedAlgorithmError",
    "UnsupportedEncryptedStructure",
    "XENC11_NAMESPACE",
    "XENC_NAMESPACE",
    "AlgorithmNotAllowed",
    "decrypt_encrypted_assertions",
    "strict_decrypt",
]


DS_NAMESPACE = "http://www.w3.org/2000/09/xmldsig#"
XENC_NAMESPACE = "http://www.w3.org/2001/04/xmlenc#"
XENC11_NAMESPACE = "http://www.w3.org/2009/xmlenc11#"
SAML_NAMESPACE = "urn:oasis:names:tc:SAML:2.0:assertion"


def _tag(namespace: str, local_name: str) -> str:
    return f"{{{namespace}}}{local_name}"


DS_KEY_INFO = _tag(DS_NAMESPACE, "KeyInfo")
DS_KEY_NAME = _tag(DS_NAMESPACE, "KeyName")
DS_X509_DATA = _tag(DS_NAMESPACE, "X509Data")
DS_X509_CERTIFICATE = _tag(DS_NAMESPACE, "X509Certificate")
DS_RETRIEVAL_METHOD = _tag(DS_NAMESPACE, "RetrievalMethod")
DS_DIGEST_METHOD = _tag(DS_NAMESPACE, "DigestMethod")

XENC_ENCRYPTION_METHOD = _tag(XENC_NAMESPACE, "EncryptionMethod")
XENC_CIPHER_DATA = _tag(XENC_NAMESPACE, "CipherData")
XENC_CIPHER_VALUE = _tag(XENC_NAMESPACE, "CipherValue")
XENC_CIPHER_REFERENCE = _tag(XENC_NAMESPACE, "CipherReference")
XENC_ENCRYPTED_DATA = _tag(XENC_NAMESPACE, "EncryptedData")
XENC_ENCRYPTED_KEY = _tag(XENC_NAMESPACE, "EncryptedKey")
XENC_REFERENCE_LIST = _tag(XENC_NAMESPACE, "ReferenceList")
XENC_DATA_REFERENCE = _tag(XENC_NAMESPACE, "DataReference")
XENC_KEY_REFERENCE = _tag(XENC_NAMESPACE, "KeyReference")
XENC_OAEP_PARAMS = _tag(XENC_NAMESPACE, "OAEPparams")

XENC11_MGF = _tag(XENC11_NAMESPACE, "MGF")

SAML_ENCRYPTED_ASSERTION = _tag(SAML_NAMESPACE, "EncryptedAssertion")
SAML_ASSERTION = _tag(SAML_NAMESPACE, "Assertion")
SAML_RESPONSE = "urn:oasis:names:tc:SAML:2.0:protocol:Response"


# Key transport algorithms.
RSA_1_5 = f"{XENC_NAMESPACE}rsa-1_5"
RSA_OAEP_MGF1P = f"{XENC_NAMESPACE}rsa-oaep-mgf1p"
RSA_OAEP = f"{XENC11_NAMESPACE}rsa-oaep"

# Content encryption algorithms.
TRIPLE_DES_CBC = f"{XENC_NAMESPACE}tripledes-cbc"
AES128_CBC = f"{XENC_NAMESPACE}aes128-cbc"
AES192_CBC = f"{XENC_NAMESPACE}aes192-cbc"
AES256_CBC = f"{XENC_NAMESPACE}aes256-cbc"
AES128_GCM = f"{XENC11_NAMESPACE}aes128-gcm"
AES192_GCM = f"{XENC11_NAMESPACE}aes192-gcm"
AES256_GCM = f"{XENC11_NAMESPACE}aes256-gcm"

KEY_TRANSPORT_ALGORITHMS = frozenset({RSA_1_5, RSA_OAEP_MGF1P, RSA_OAEP})

_CONTENT_ALGORITHMS = {
    TRIPLE_DES_CBC: ("3DES", 24, 8, "cbc"),
    AES128_CBC: ("AES", 16, 16, "cbc"),
    AES192_CBC: ("AES", 24, 16, "cbc"),
    AES256_CBC: ("AES", 32, 16, "cbc"),
    AES128_GCM: ("AES", 16, 12, "gcm"),
    AES192_GCM: ("AES", 24, 12, "gcm"),
    AES256_GCM: ("AES", 32, 12, "gcm"),
}

_DIGEST_ALGORITHMS = {
    f"{DS_NAMESPACE}sha1": hashes.SHA1,
    f"{DS_NAMESPACE}sha224": hashes.SHA224,
    f"{DS_NAMESPACE}sha256": hashes.SHA256,
    f"{DS_NAMESPACE}sha384": hashes.SHA384,
    f"{DS_NAMESPACE}sha512": hashes.SHA512,
    f"{XENC_NAMESPACE}sha1": hashes.SHA1,
    f"{XENC_NAMESPACE}sha224": hashes.SHA224,
    f"{XENC_NAMESPACE}sha256": hashes.SHA256,
    f"{XENC_NAMESPACE}sha384": hashes.SHA384,
    f"{XENC_NAMESPACE}sha512": hashes.SHA512,
}

_MGF_ALGORITHMS = {
    f"{XENC11_NAMESPACE}mgf1sha1": hashes.SHA1,
    f"{XENC11_NAMESPACE}mgf1sha224": hashes.SHA224,
    f"{XENC11_NAMESPACE}mgf1sha256": hashes.SHA256,
    f"{XENC11_NAMESPACE}mgf1sha384": hashes.SHA384,
    f"{XENC11_NAMESPACE}mgf1sha512": hashes.SHA512,
}


class StrictDecryptionError(SAMLError):
    """Base class for all strict decryption failures.

    The ``category`` attribute gives callers a stable classification that is
    independent of the human readable message.
    """

    category = "strict_decryption_error"


class StrictDecryptionConfigurationError(StrictDecryptionError):
    category = "configuration"


class MalformedEncryptedElement(StrictDecryptionError):
    category = "malformed"


class DuplicateIdError(StrictDecryptionError):
    category = "duplicate_id"


class ExternalReferenceError(StrictDecryptionError):
    category = "external_reference"


class UnsupportedEncryptedStructure(StrictDecryptionError):
    category = "unsupported_structure"


class UnsupportedAlgorithmError(StrictDecryptionError):
    category = "unsupported_algorithm"


class AlgorithmNotAllowedError(StrictDecryptionError):
    category = "algorithm_not_allowed"


class KeyResolutionError(StrictDecryptionError):
    category = "key_resolution"


class UnknownKeyError(KeyResolutionError):
    category = "unknown_key"


class AmbiguousKeyError(KeyResolutionError):
    category = "ambiguous_key"


class KeyIdentifierMismatchError(KeyResolutionError):
    category = "key_identifier_mismatch"


class RecipientMismatchError(StrictDecryptionError):
    category = "recipient_mismatch"


class ReferenceMismatchError(StrictDecryptionError):
    category = "reference_mismatch"


class StrictDecryptionFailed(StrictDecryptionError):
    category = "decryption_failed"


class DecryptedContentError(StrictDecryptionError):
    category = "decrypted_content"


class AssertionCountError(StrictDecryptionError):
    category = "assertion_count"


@dataclass(frozen=True)
class AlgorithmCombination:
    """One allowed key transport/content encryption pair."""

    key_transport: str
    content_encryption: str


@dataclass
class DecryptionKey:
    """A candidate private key, identified by a configured key id.

    ``private_key`` may be a PEM string/bytes or an object implementing
    ``decrypt(ciphertext, padding)``.  The latter is useful for tests and for
    hardware backed keys.  ``certificate`` is optional; when present it is used
    to match ``ds:X509Certificate`` values in ``KeyInfo``.
    """

    key_id: str
    private_key: Union[bytes, str, object]
    certificate: Optional[Union[bytes, str, x509.Certificate]] = None
    _key_object: object = field(default=None, init=False, repr=False)
    _certificate_object: Optional[x509.Certificate] = field(default=None, init=False, repr=False)

    def __post_init__(self):
        if not isinstance(self.key_id, str) or not self.key_id:
            raise StrictDecryptionConfigurationError("A non-empty key_id is required")

        key = self.private_key
        if isinstance(key, str):
            key = key.encode("ascii")
        if isinstance(key, (bytes, bytearray)):
            try:
                key = serialization.load_pem_private_key(bytes(key), password=None)
            except (ValueError, TypeError) as exc:
                raise StrictDecryptionConfigurationError(
                    f"Cannot load private key for {self.key_id!r}"
                ) from exc
        if not hasattr(key, "decrypt"):
            raise StrictDecryptionConfigurationError(
                f"Private key {self.key_id!r} does not support decrypt()"
            )
        self._key_object = key

        cert = self.certificate
        if isinstance(cert, (bytes, bytearray)):
            cert = bytes(cert)
            try:
                if b"-----BEGIN" in cert:
                    cert = x509.load_pem_x509_certificate(cert)
                else:
                    cert = x509.load_der_x509_certificate(cert)
            except ValueError as exc:
                raise StrictDecryptionConfigurationError(
                    f"Cannot load certificate for {self.key_id!r}"
                ) from exc
        elif isinstance(cert, str):
            try:
                cert = x509.load_pem_x509_certificate(cert.encode("ascii"))
            except ValueError as exc:
                raise StrictDecryptionConfigurationError(
                    f"Cannot load certificate for {self.key_id!r}"
                ) from exc
        if cert is not None and not isinstance(cert, x509.Certificate):
            raise StrictDecryptionConfigurationError(
                f"certificate for {self.key_id!r} is not an X.509 certificate"
            )
        self._certificate_object = cert

    @property
    def key(self):
        return self._key_object

    def matches_certificate(self, certificate: x509.Certificate) -> bool:
        if self._certificate_object is not None:
            if self._certificate_object.fingerprint(hashes.SHA256()) == certificate.fingerprint(
                hashes.SHA256()
            ):
                return True

        private_key = self._key_object
        if not isinstance(private_key, rsa.RSAPrivateKey):
            return False
        try:
            expected = private_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            actual = certificate.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        except (TypeError, ValueError):
            return False
        return expected == actual


@dataclass
class StrictDecryptionConfig:
    """RP controlled policy for receiving encrypted assertions.

    :param allowed_algorithms: Iterable of allowed
        ``(key_transport, content_encryption)`` pairs.  Both algorithm values
        must match exactly; no fallback is attempted.
    :param keys: Candidate :class:`DecryptionKey` objects.  Their ``key_id``
        values must be unique.
    :param expected_recipient: Recipient that every selected ``EncryptedKey``
        must carry.  When set, a missing ``Recipient`` is a failure.
    :param expected_assertion_count: Exact number of assertions (plaintext plus
        decrypted) that the response must yield.
    :param require_assertion_signature: When true the normal response
        verification is instructed to require an inner assertion signature.
    :param allow_plaintext_assertions: Whether plaintext ``Assertion`` siblings
        count towards ``expected_assertion_count``.  They are always still
        subject to the normal assertion checks.
    :param allow_advice_encrypted_assertions: Nested encrypted assertions in
        ``Advice`` are rejected by default because they are easy to place
        outside a response signature.
    """

    allowed_algorithms: Sequence[Union[AlgorithmCombination, Tuple[str, str]]]
    keys: Sequence[DecryptionKey]
    expected_recipient: Optional[str] = None
    expected_assertion_count: int = 1
    require_assertion_signature: bool = False
    allow_plaintext_assertions: bool = True
    allow_advice_encrypted_assertions: bool = False

    def __post_init__(self):
        combinations = []
        for item in self.allowed_algorithms:
            if isinstance(item, AlgorithmCombination):
                combination = item
            else:
                try:
                    key_transport, content_encryption = item
                except (TypeError, ValueError) as exc:
                    raise StrictDecryptionConfigurationError(
                        "allowed_algorithms entries must be (key_transport, content_encryption) pairs"
                    ) from exc
                combination = AlgorithmCombination(str(key_transport), str(content_encryption))
            if combination.key_transport not in KEY_TRANSPORT_ALGORITHMS:
                raise StrictDecryptionConfigurationError(
                    f"Unsupported key transport algorithm {combination.key_transport!r}"
                )
            if combination.content_encryption not in _CONTENT_ALGORITHMS:
                raise StrictDecryptionConfigurationError(
                    f"Unsupported content encryption algorithm {combination.content_encryption!r}"
                )
            combinations.append(combination)
        if not combinations:
            raise StrictDecryptionConfigurationError("At least one allowed algorithm pair is required")

        keys = tuple(self.keys)
        if not keys:
            raise StrictDecryptionConfigurationError("At least one candidate key is required")
        seen_key_ids: Set[str] = set()
        for candidate in keys:
            if not isinstance(candidate, DecryptionKey):
                raise StrictDecryptionConfigurationError("keys must contain DecryptionKey instances")
            if candidate.key_id in seen_key_ids:
                raise StrictDecryptionConfigurationError(
                    f"Duplicate candidate key id {candidate.key_id!r}"
                )
            seen_key_ids.add(candidate.key_id)

        if self.expected_assertion_count < 0:
            raise StrictDecryptionConfigurationError("expected_assertion_count cannot be negative")
        if self.expected_recipient is not None and not isinstance(self.expected_recipient, str):
            raise StrictDecryptionConfigurationError("expected_recipient must be a string")

        self.allowed_algorithms = frozenset(combinations)
        self.keys = keys

    def algorithm_allowed(self, key_transport: str, content_encryption: str) -> bool:
        return AlgorithmCombination(key_transport, content_encryption) in self.allowed_algorithms


# Convenient aliases for callers that prefer a policy/receiver vocabulary.
StrictDecryptConfig = StrictDecryptionConfig
StrictDecryptionPolicy = StrictDecryptionConfig
AlgorithmPair = AlgorithmCombination
CandidateKey = DecryptionKey


@dataclass(frozen=True)
class DecryptedAssertion:
    """Traceability record for one decrypted assertion.

    ``raw_xml`` is the exact plaintext produced by the decryption operation.
    It is intentionally available to the caller but is never logged by this
    module.
    """

    source_index: int
    source_path: Tuple[int, ...]
    encrypted_data_id: Optional[str]
    encrypted_key_id: Optional[str]
    key_id: str
    key_transport: str
    content_encryption: str
    plaintext_sha256: str
    raw_xml: bytes
    assertion: object

    @property
    def assertion_id(self) -> Optional[str]:
        return getattr(self.assertion, "id", None)


@dataclass
class StrictDecryptionResult:
    original_xml: str
    decrypted_xml: str
    assertions: List[DecryptedAssertion]
    plaintext_assertions: List[object]
    source_encrypted_ids: Dict[int, Optional[str]]

    @property
    def assertion_count(self) -> int:
        return len(self.assertions) + len(self.plaintext_assertions)

    def assertion_by_source(self, source_index: int) -> DecryptedAssertion:
        for item in self.assertions:
            if item.source_index == source_index:
                return item
        raise KeyError(source_index)

    def assertion_by_id(self, assertion_id: str) -> DecryptedAssertion:
        for item in self.assertions:
            if item.assertion_id == assertion_id:
                return item
        raise KeyError(assertion_id)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _direct_children(element, tag: str) -> List:
    return [child for child in list(element) if child.tag == tag]


def _one_direct_child(element, tag: str, description: str):
    children = _direct_children(element, tag)
    if len(children) != 1:
        raise MalformedEncryptedElement(f"{description} must contain exactly one {_local_name(tag)}")
    return children[0]


def _optional_one_direct_child(element, tag: str, description: str):
    children = _direct_children(element, tag)
    if len(children) > 1:
        raise MalformedEncryptedElement(f"{description} must not contain multiple {_local_name(tag)}")
    return children[0] if children else None


def _parse_xml(xml: Union[str, bytes]):
    if isinstance(xml, str):
        data = xml.encode("utf-8")
    else:
        data = bytes(xml)
    try:
        root = DefusedElementTree.fromstring(data)
    except (DefusedXmlException, StdElementTree.ParseError, ValueError, TypeError) as exc:
        raise MalformedEncryptedElement("The SAML response is not safe, well-formed XML") from exc
    return root, data


def _index_ids(root) -> Dict[str, object]:
    """Index every Id/ID/id in the response and reject ambiguity."""

    ids: Dict[str, object] = {}
    for element in root.iter():
        for attribute in ("Id", "ID", "id"):
            value = element.get(attribute)
            if value is None:
                continue
            if value in ids:
                raise DuplicateIdError(f"Duplicate XML ID {value!r}")
            ids[value] = element
    return ids


def _parent_map(root) -> Mapping[object, object]:
    return {child: parent for parent in root.iter() for child in list(parent)}


def _reject_external_key_resolution(root) -> None:
    for element in root.iter():
        if element.tag == DS_RETRIEVAL_METHOD:
            raise ExternalReferenceError("KeyInfo RetrievalMethod is not allowed in strict mode")
        if element.tag == XENC_CIPHER_REFERENCE:
            raise ExternalReferenceError("CipherReference is not allowed in strict mode")


def _validate_reference_lists(root, ids: Mapping[str, object]) -> Dict[int, Set[str]]:
    """Validate all ReferenceList entries and return key->authorised data ids.

    The dictionary is keyed by ``id(EncryptedKey element)`` because ElementTree
    elements are not hashable by value.
    """

    parents = _parent_map(root)
    references: Dict[int, Set[str]] = {}
    seen_reference_lists: Set[int] = set()

    for reference_list in root.iter(XENC_REFERENCE_LIST):
        parent = parents.get(reference_list)
        if parent is None or parent.tag != XENC_ENCRYPTED_KEY:
            raise MalformedEncryptedElement("ReferenceList must be a child of EncryptedKey")
        if id(parent) in seen_reference_lists:
            raise MalformedEncryptedElement(
                "EncryptedKey must not contain multiple ReferenceList elements"
            )
        seen_reference_lists.add(id(parent))

        authorised = references.setdefault(id(parent), set())
        for reference in list(reference_list):
            if reference.tag not in (XENC_DATA_REFERENCE, XENC_KEY_REFERENCE):
                raise MalformedEncryptedElement(
                    f"Unsupported ReferenceList child {_local_name(reference.tag)!r}"
                )
            uri = reference.get("URI")
            if not uri or not uri.startswith("#") or len(uri) == 1:
                raise ExternalReferenceError(
                    "ReferenceList entries must be local '#id' references"
                )
            target_id = uri[1:]
            target = ids.get(target_id)
            if target is None:
                raise ReferenceMismatchError(
                    f"ReferenceList points at unknown local ID {target_id!r}"
                )
            if reference.tag == XENC_DATA_REFERENCE:
                if target.tag != XENC_ENCRYPTED_DATA:
                    raise ReferenceMismatchError(
                        f"DataReference {target_id!r} does not point at EncryptedData"
                    )
                if target_id in authorised:
                    raise ReferenceMismatchError(
                        f"Duplicate DataReference {target_id!r}"
                    )
                authorised.add(target_id)
            else:
                if target.tag != XENC_ENCRYPTED_KEY:
                    raise ReferenceMismatchError(
                        f"KeyReference {target_id!r} does not point at EncryptedKey"
                    )
                raise UnsupportedEncryptedStructure(
                    "EncryptedKey key wrapping chains are not supported in strict mode"
                )

    return references


def _read_encryption_method(container, description: str) -> Tuple[str, object]:
    method = _one_direct_child(container, XENC_ENCRYPTION_METHOD, description)
    algorithm = method.get("Algorithm")
    if not algorithm:
        raise MalformedEncryptedElement(f"{description} has no EncryptionMethod/@Algorithm")
    return algorithm, method


def _read_cipher_value(container, description: str) -> bytes:
    cipher_data = _one_direct_child(container, XENC_CIPHER_DATA, description)
    if _direct_children(cipher_data, XENC_CIPHER_REFERENCE):
        raise ExternalReferenceError(f"{description} uses CipherReference")
    cipher_value = _one_direct_child(cipher_data, XENC_CIPHER_VALUE, description)
    text = "".join((cipher_value.text or "").split())
    if not text:
        raise MalformedEncryptedElement(f"{description} has an empty CipherValue")
    try:
        value = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MalformedEncryptedElement(f"{description} has invalid base64 CipherValue") from exc
    if not value:
        raise MalformedEncryptedElement(f"{description} has an empty CipherValue")
    return value


def _parse_x509_certificate(text: str) -> x509.Certificate:
    try:
        der = base64.b64decode("".join(text.split()), validate=True)
        return x509.load_der_x509_certificate(der)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise KeyResolutionError("EncryptedKey KeyInfo contains an invalid X509Certificate") from exc


def _encrypted_key_identifiers(key_info) -> Tuple[Optional[str], List[x509.Certificate]]:
    if key_info is None:
        return None, []

    key_names = _direct_children(key_info, DS_KEY_NAME)
    if len(key_names) > 1:
        raise AmbiguousKeyError("EncryptedKey KeyInfo contains multiple KeyName values")
    key_name = None
    if key_names:
        key_name = (key_names[0].text or "").strip() or None

    certificates = []
    for x509_data in _direct_children(key_info, DS_X509_DATA):
        for cert_element in _direct_children(x509_data, DS_X509_CERTIFICATE):
            certificate = _parse_x509_certificate(cert_element.text or "")
            certificates.append(certificate)
    return key_name, certificates


def _select_candidate_key(
    config: StrictDecryptionConfig,
    encrypted_key,
) -> Tuple[DecryptionKey, Optional[str]]:
    key_info = _optional_one_direct_child(encrypted_key, DS_KEY_INFO, "EncryptedKey")
    if key_info is not None and _direct_children(key_info, XENC_ENCRYPTED_KEY):
        raise UnsupportedEncryptedStructure(
            "Nested EncryptedKey key wrapping is not supported in strict mode"
        )

    key_name, certificates = _encrypted_key_identifiers(key_info)
    by_name = {candidate.key_id: candidate for candidate in config.keys}

    selected: Optional[DecryptionKey] = None
    if key_name is not None:
        selected = by_name.get(key_name)
        if selected is None:
            raise UnknownKeyError(f"No configured private key matches KeyName {key_name!r}")

    if certificates:
        matching = [
            candidate
            for candidate in config.keys
            if any(candidate.matches_certificate(certificate) for certificate in certificates)
        ]
        if not matching:
            raise UnknownKeyError("No configured private key matches the X509Certificate in KeyInfo")
        if len(matching) > 1:
            raise AmbiguousKeyError("Multiple configured private keys match the KeyInfo certificate")
        certificate_match = matching[0]
        if selected is not None and selected.key_id != certificate_match.key_id:
            raise KeyIdentifierMismatchError(
                "KeyName and X509Certificate in KeyInfo identify different private keys"
            )
        selected = certificate_match

    if selected is None:
        if len(config.keys) != 1:
            raise AmbiguousKeyError(
                "EncryptedKey has no unambiguous key identifier and multiple candidate keys are configured"
            )
        selected = config.keys[0]

    return selected, key_name


def _check_recipient(config: StrictDecryptionConfig, encrypted_key) -> None:
    if config.expected_recipient is None:
        return
    recipient = encrypted_key.get("Recipient")
    if recipient is None:
        raise RecipientMismatchError("EncryptedKey is missing the required Recipient")
    if recipient != config.expected_recipient:
        raise RecipientMismatchError("EncryptedKey Recipient does not match the configured recipient")


def _oaep_padding(method, key_transport: str):
    if key_transport == RSA_1_5:
        return asymmetric_padding.PKCS1v15()

    if key_transport == RSA_OAEP_MGF1P:
        digest = hashes.SHA1
        label = None
        oaep_params = _optional_one_direct_child(method, XENC_OAEP_PARAMS, "EncryptionMethod")
        if oaep_params is not None and (oaep_params.text or "").strip():
            try:
                label = base64.b64decode("".join((oaep_params.text or "").split()), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise MalformedEncryptedElement("Invalid OAEPparams value") from exc
        return asymmetric_padding.OAEP(
            mgf=asymmetric_padding.MGF1(algorithm=digest()),
            algorithm=digest(),
            label=label,
        )

    if key_transport == RSA_OAEP:
        digest_algorithm = hashes.SHA1
        mgf_algorithm = hashes.SHA1

        digest_method = _optional_one_direct_child(method, DS_DIGEST_METHOD, "EncryptionMethod")
        if digest_method is not None:
            digest_uri = digest_method.get("Algorithm")
            digest_class = _DIGEST_ALGORITHMS.get(digest_uri)
            if digest_class is None:
                raise UnsupportedAlgorithmError("Unsupported OAEP DigestMethod")
            digest_algorithm = digest_class

        mgf = _optional_one_direct_child(method, XENC11_MGF, "EncryptionMethod")
        if mgf is not None:
            mgf_uri = mgf.get("Algorithm")
            mgf_class = _MGF_ALGORITHMS.get(mgf_uri)
            if mgf_class is None:
                raise UnsupportedAlgorithmError("Unsupported OAEP MGF algorithm")
            mgf_algorithm = mgf_class

        label = None
        oaep_params = _optional_one_direct_child(method, XENC_OAEP_PARAMS, "EncryptionMethod")
        if oaep_params is not None and (oaep_params.text or "").strip():
            try:
                label = base64.b64decode("".join((oaep_params.text or "").split()), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise MalformedEncryptedElement("Invalid OAEPparams value") from exc

        return asymmetric_padding.OAEP(
            mgf=asymmetric_padding.MGF1(algorithm=mgf_algorithm()),
            algorithm=digest_algorithm(),
            label=label,
        )

    raise UnsupportedAlgorithmError(f"Unsupported key transport algorithm {key_transport!r}")


def _decrypt_session_key(
    encrypted_key,
    method,
    key_transport: str,
    candidate: DecryptionKey,
) -> bytes:
    ciphertext = _read_cipher_value(encrypted_key, "EncryptedKey")
    padding = _oaep_padding(method, key_transport)
    try:
        session_key = candidate.key.decrypt(ciphertext, padding)
    except Exception as exc:
        # Do not include ciphertext, key material or library messages here.
        raise StrictDecryptionFailed("The configured private key could not decrypt the session key") from exc
    if not session_key:
        raise StrictDecryptionFailed("The decrypted session key is empty")
    return session_key


def _unpad_cbc(plaintext: bytes, block_size: int) -> bytes:
    unpadder = symmetric_padding.PKCS7(block_size * 8).unpadder()
    try:
        return unpadder.update(plaintext) + unpadder.finalize()
    except ValueError as exc:
        raise StrictDecryptionFailed("Invalid PKCS#7 padding in decrypted content") from exc


def _decrypt_content(
    ciphertext: bytes,
    session_key: bytes,
    content_encryption: str,
) -> bytes:
    try:
        family, key_length, iv_length, mode = _CONTENT_ALGORITHMS[content_encryption]
    except KeyError as exc:
        raise UnsupportedAlgorithmError(
            f"Unsupported content encryption algorithm {content_encryption!r}"
        ) from exc

    if len(session_key) != key_length:
        raise StrictDecryptionFailed(
            "The session key length does not match the declared content encryption algorithm"
        )
    if len(ciphertext) <= iv_length:
        raise StrictDecryptionFailed("The encrypted content is too short")

    iv = ciphertext[:iv_length]
    body = ciphertext[iv_length:]

    try:
        if mode == "gcm":
            plaintext = AESGCM(session_key).decrypt(iv, body, None)
        elif family == "AES":
            decryptor = Cipher(algorithms.AES(session_key), modes.CBC(iv)).decryptor()
            padded = decryptor.update(body) + decryptor.finalize()
            plaintext = _unpad_cbc(padded, 16)
        elif family == "3DES":
            decryptor = Cipher(TripleDES(session_key), modes.CBC(iv)).decryptor()
            padded = decryptor.update(body) + decryptor.finalize()
            plaintext = _unpad_cbc(padded, 8)
        else:  # pragma: no cover - guarded by the table above
            raise UnsupportedAlgorithmError(
                f"Unsupported content encryption algorithm {content_encryption!r}"
            )
    except InvalidTag as exc:
        raise StrictDecryptionFailed("Authentication failed for the encrypted content") from exc
    except StrictDecryptionError:
        raise
    except Exception as exc:
        raise StrictDecryptionFailed("The encrypted content could not be decrypted") from exc

    return plaintext


def _validate_plaintext_assertion(plaintext: bytes, ids: Mapping[str, object]) -> object:
    try:
        root = DefusedElementTree.fromstring(plaintext)
    except (DefusedXmlException, StdElementTree.ParseError, ValueError, TypeError) as exc:
        raise DecryptedContentError("Decrypted assertion is not well-formed XML") from exc
    if root.tag != SAML_ASSERTION:
        raise DecryptedContentError("Decrypted content is not a single SAML Assertion")
    for element in root.iter():
        if element.tag in (SAML_ENCRYPTED_ASSERTION, XENC_ENCRYPTED_DATA):
            raise UnsupportedEncryptedStructure(
                "Nested encrypted content inside an EncryptedAssertion is not supported"
            )

    try:
        assertion = saml.assertion_from_string(plaintext)
    except Exception as exc:
        raise DecryptedContentError("Decrypted XML could not be parsed as a SAML Assertion") from exc

    assertion_id = getattr(assertion, "id", None)
    if not assertion_id:
        raise DecryptedContentError("Decrypted Assertion has no ID")
    if assertion_id in ids:
        raise DuplicateIdError(
            f"Decrypted assertion ID {assertion_id!r} collides with an ID in the original response"
        )
    return assertion


def _find_encrypted_data(encrypted_assertion) -> object:
    element_children = list(encrypted_assertion)
    encrypted_data = [child for child in element_children if child.tag == XENC_ENCRYPTED_DATA]
    if len(encrypted_data) != 1:
        raise MalformedEncryptedElement(
            "EncryptedAssertion must contain exactly one EncryptedData"
        )
    unsupported = [
        child
        for child in element_children
        if child.tag not in (XENC_ENCRYPTED_DATA, XENC_ENCRYPTED_KEY)
    ]
    if unsupported:
        raise UnsupportedEncryptedStructure(
            "EncryptedAssertion contains elements other than EncryptedData/EncryptedKey"
        )
    return encrypted_data[0]


def _authorised_encrypted_keys(
    root,
    encrypted_data,
    references: Mapping[int, Set[str]],
    sibling_keys: Sequence[object] = (),
) -> List[object]:
    """Return only EncryptedKeys authorised for ``encrypted_data``."""

    data_id = encrypted_data.get("Id")
    contained_keys: List[object] = []
    key_info = _optional_one_direct_child(encrypted_data, DS_KEY_INFO, "EncryptedData")
    if key_info is not None:
        contained_keys = _direct_children(key_info, XENC_ENCRYPTED_KEY)
        if len(contained_keys) > 1:
            raise AmbiguousKeyError("EncryptedData KeyInfo contains multiple EncryptedKey elements")

    referenced_keys: List[object] = []
    if data_id:
        for encrypted_key in root.iter(XENC_ENCRYPTED_KEY):
            if encrypted_key in contained_keys:
                continue
            if data_id in references.get(id(encrypted_key), set()):
                referenced_keys.append(encrypted_key)

    sibling_authorised: List[object] = []
    unreferenced_siblings = [
        key
        for key in sibling_keys
        if not references.get(id(key))
    ]
    for encrypted_key in sibling_keys:
        references_for_key = references.get(id(encrypted_key)) or set()
        if not references_for_key:
            continue
        if data_id is None or data_id not in references_for_key:
            raise ReferenceMismatchError(
                "An EncryptedKey in EncryptedAssertion references a different EncryptedData"
            )
        sibling_authorised.append(encrypted_key)
    if len(unreferenced_siblings) == 1 and not sibling_authorised:
        # SAML's EncryptedElementType permits a single EncryptedKey sibling.
        # With no ReferenceList it can only apply to the sole EncryptedData in
        # this EncryptedAssertion.
        sibling_authorised.append(unreferenced_siblings[0])
    elif len(unreferenced_siblings) > 1:
        raise AmbiguousKeyError(
            "Multiple unreferenced EncryptedKey siblings make key selection ambiguous"
        )

    authorised: List[object] = []
    for encrypted_key in contained_keys + referenced_keys + sibling_authorised:
        if encrypted_key not in authorised:
            authorised.append(encrypted_key)
    if not authorised:
        raise UnknownKeyError(
            "No EncryptedKey is authorised to decrypt this EncryptedData"
        )

    # A contained key is implicitly authorised for its containing data.  If it
    # also has a ReferenceList, every reference must point at that same data.
    for encrypted_key in contained_keys:
        references_for_key = references.get(id(encrypted_key))
        if references_for_key:
            if data_id is None or references_for_key != {data_id}:
                raise ReferenceMismatchError(
                    "A contained EncryptedKey references a different EncryptedData"
                )

    return authorised


def _path_to(root, target) -> Tuple[int, ...]:
    path: List[int] = []

    def walk(element, current):
        if element is target:
            return current
        for index, child in enumerate(list(element)):
            found = walk(child, current + (index,))
            if found is not None:
                return found
        return None

    result = walk(root, ())
    return result if result is not None else ()


def decrypt_encrypted_assertions(
    xml: Union[str, bytes],
    config: StrictDecryptionConfig,
) -> StrictDecryptionResult:
    """Decrypt all top-level ``EncryptedAssertion`` elements under one policy.

    The function is deliberately atomic: everything is parsed, referenced and
    validated into local structures first.  A failure raises a classified
    :class:`StrictDecryptionError` and returns nothing, so the caller cannot
    accidentally keep a partially decrypted assertion.
    """

    if not isinstance(config, StrictDecryptionConfig):
        raise StrictDecryptionConfigurationError(
            "config must be a StrictDecryptionConfig instance"
        )

    root, original_bytes = _parse_xml(xml)
    if root.tag not in (SAML_RESPONSE, _tag("urn:oasis:names:tc:SAML:2.0:protocol", "Response")):
        raise UnsupportedEncryptedStructure("Strict decryption requires a SAML Response root")

    _reject_external_key_resolution(root)
    ids = _index_ids(root)
    references = _validate_reference_lists(root, ids)

    direct_children = list(root)
    encrypted_assertions = [
        child for child in direct_children if child.tag == SAML_ENCRYPTED_ASSERTION
    ]
    plaintext_elements = [child for child in direct_children if child.tag == SAML_ASSERTION]

    nested_encrypted_assertions = [
        element
        for element in root.iter(SAML_ENCRYPTED_ASSERTION)
        if element not in encrypted_assertions
    ]
    if nested_encrypted_assertions and not config.allow_advice_encrypted_assertions:
        raise UnsupportedEncryptedStructure(
            "EncryptedAssertion elements outside the Response child list are not allowed"
        )

    if not plaintext_elements and not encrypted_assertions:
        raise AssertionCountError("Response contains no assertions")
    if plaintext_elements and not config.allow_plaintext_assertions:
        raise UnsupportedEncryptedStructure("Plaintext assertions are not allowed by this policy")

    # Make sure every encrypted blob in the response is one of the assertion
    # blobs we are about to inspect.  This prevents a hidden encrypted
    # attribute/assertion from being handled by a second, less strict path.
    allowed_encrypted_data = {id(_find_encrypted_data(item)) for item in encrypted_assertions}
    for encrypted_data in root.iter(XENC_ENCRYPTED_DATA):
        if id(encrypted_data) not in allowed_encrypted_data:
            raise UnsupportedEncryptedStructure(
                "EncryptedData outside a top-level EncryptedAssertion is not allowed"
            )

    decrypted: List[DecryptedAssertion] = []
    source_ids: Dict[int, Optional[str]] = {}
    seen_plaintext_ids = set(ids)

    for source_index, encrypted_assertion in enumerate(encrypted_assertions):
        encrypted_data = _find_encrypted_data(encrypted_assertion)
        sibling_keys = [
            child
            for child in list(encrypted_assertion)
            if child.tag == XENC_ENCRYPTED_KEY
        ]
        data_id = encrypted_data.get("Id")
        source_ids[source_index] = data_id

        content_encryption, content_method = _read_encryption_method(
            encrypted_data, "EncryptedData"
        )
        if content_encryption not in _CONTENT_ALGORITHMS:
            raise UnsupportedAlgorithmError(
                f"Unsupported content encryption algorithm {content_encryption!r}"
            )
        content_ciphertext = _read_cipher_value(encrypted_data, "EncryptedData")

        authorised_keys = _authorised_encrypted_keys(
            root, encrypted_data, references, sibling_keys
        )

        selected_key = None
        selected_candidate = None
        selected_key_transport = None
        selected_method = None

        for encrypted_key in authorised_keys:
            key_transport, key_method = _read_encryption_method(
                encrypted_key, "EncryptedKey"
            )
            if key_transport not in KEY_TRANSPORT_ALGORITHMS:
                raise UnsupportedAlgorithmError(
                    f"Unsupported key transport algorithm {key_transport!r}"
                )

            # Algorithm policy is checked here, before any private key call.
            if not config.algorithm_allowed(key_transport, content_encryption):
                raise AlgorithmNotAllowedError(
                    f"Algorithm pair ({key_transport}, {content_encryption}) is not allowed"
                )

            _check_recipient(config, encrypted_key)
            candidate, _ = _select_candidate_key(config, encrypted_key)

            if selected_key is not None:
                # More than one key passed the policy checks.  Treat this as an
                # ambiguous key selection rather than silently trying both.
                raise AmbiguousKeyError(
                    "Multiple EncryptedKey elements are authorised and usable for one EncryptedData"
                )

            selected_key = encrypted_key
            selected_candidate = candidate
            selected_key_transport = key_transport
            selected_method = key_method

        if selected_key is None or selected_candidate is None:
            raise UnknownKeyError("No authorised EncryptedKey could be selected")

        session_key = _decrypt_session_key(
            selected_key,
            selected_method,
            selected_key_transport,
            selected_candidate,
        )
        plaintext = _decrypt_content(
            content_ciphertext, session_key, content_encryption
        )
        assertion = _validate_plaintext_assertion(plaintext, seen_plaintext_ids)

        assertion_id = getattr(assertion, "id", None)
        if assertion_id:
            seen_plaintext_ids.add(assertion_id)

        decrypted.append(
            DecryptedAssertion(
                source_index=source_index,
                source_path=_path_to(root, encrypted_assertion),
                encrypted_data_id=data_id,
                encrypted_key_id=selected_key.get("Id"),
                key_id=selected_candidate.key_id,
                key_transport=selected_key_transport,
                content_encryption=content_encryption,
                plaintext_sha256=hashlib.sha256(plaintext).hexdigest(),
                raw_xml=plaintext,
                assertion=assertion,
            )
        )
        logger.debug(
            "Strictly decrypted assertion source_index=%s data_id=%r key_id=%r",
            source_index,
            data_id,
            selected_candidate.key_id,
        )

    total_assertions = len(decrypted) + len(plaintext_elements)
    if total_assertions != config.expected_assertion_count:
        raise AssertionCountError(
            f"Expected {config.expected_assertion_count} assertion(s), got {total_assertions}"
        )

    # Build an informational decrypted tree for traceability.  Signature
    # verification uses each assertion's original plaintext bytes, not this
    # reserialized tree.
    decrypted_root = copy.deepcopy(root)
    decrypted_children = list(decrypted_root)
    encrypted_positions = [
        index
        for index, child in enumerate(decrypted_children)
        if child.tag == SAML_ENCRYPTED_ASSERTION
    ]
    for position, item in zip(encrypted_positions, decrypted):
        replacement = DefusedElementTree.fromstring(item.raw_xml)
        decrypted_children[position] = replacement
    try:
        decrypted_xml = StdElementTree.tostring(
            decrypted_root, encoding="unicode"
        )
    except Exception:  # pragma: no cover - defensive for unusual extension content
        decrypted_xml = ""

    plaintext_assertions = []
    for element in plaintext_elements:
        try:
            plaintext_assertions.append(saml.assertion_from_string(StdElementTree.tostring(element)))
        except Exception as exc:
            raise DecryptedContentError(
                "A plaintext Assertion could not be parsed"
            ) from exc

    return StrictDecryptionResult(
        original_xml=original_bytes.decode("utf-8", errors="replace"),
        decrypted_xml=decrypted_xml,
        assertions=decrypted,
        plaintext_assertions=plaintext_assertions,
        source_encrypted_ids=source_ids,
    )


class StrictDecryptionReceiver:
    """Small reusable wrapper around :func:`decrypt_encrypted_assertions`."""

    def __init__(self, config: StrictDecryptionConfig):
        if not isinstance(config, StrictDecryptionConfig):
            raise StrictDecryptionConfigurationError(
                "config must be a StrictDecryptionConfig instance"
            )
        self.config = config

    def decrypt(self, xml: Union[str, bytes]) -> StrictDecryptionResult:
        return decrypt_encrypted_assertions(xml, self.config)


StrictEncryptedAssertionReceiver = StrictDecryptionReceiver
StrictDecryptResult = StrictDecryptionResult
strict_decrypt = decrypt_encrypted_assertions

# Short aliases used by a few integrations.
DuplicateId = DuplicateIdError
ExternalUriError = ExternalReferenceError
RecipientMismatch = RecipientMismatchError
AlgorithmNotAllowed = AlgorithmNotAllowedError
DecryptionFailed = StrictDecryptionFailed
