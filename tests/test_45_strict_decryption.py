"""Regression tests for :mod:`saml2.strict_decrypt`.

All keys and XML are generated locally.  No identity provider or network
access is involved.
"""

import base64
import logging
import os
from datetime import datetime
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding as asymmetric_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers import modes
from cryptography.x509.oid import NameOID
import pytest

from saml2 import saml
from saml2 import samlp
from saml2 import sigver
from saml2 import time_util
from saml2.attribute_converter import ac_factory
from saml2.cert import read_cert_from_file
from saml2.response import AuthnResponse
from saml2.response import response_factory
from saml2.s_utils import do_attribute_statement
from saml2.s_utils import factory
from saml2.sigver import CryptoBackendXmlSec1
from saml2.sigver import get_xmlsec_binary
from saml2.sigver import pre_signature_part
from saml2.strict_decrypt import AES128_CBC
from saml2.strict_decrypt import AES256_CBC
from saml2.strict_decrypt import AlgorithmNotAllowedError
from saml2.strict_decrypt import DecryptionKey
from saml2.strict_decrypt import DuplicateIdError
from saml2.strict_decrypt import ExternalReferenceError
from saml2.strict_decrypt import RecipientMismatchError
from saml2.strict_decrypt import RSA_1_5
from saml2.strict_decrypt import RSA_OAEP_MGF1P
from saml2.strict_decrypt import StrictDecryptionConfig
from saml2.strict_decrypt import StrictDecryptionError
from saml2.strict_decrypt import decrypt_encrypted_assertions


SP_ENTITY_ID = "https://sp.example.org"
ACS = "https://sp.example.org/acs"
IDP_ENTITY_ID = "https://idp.example.org"
KEY_ID = "sp-encryption-key"
RESPONSE_NODE = "urn:oasis:names:tc:SAML:2.0:protocol:Response"
ASSERTION_NODE = "urn:oasis:names:tc:SAML:2.0:assertion:Assertion"

DS_NS = "http://www.w3.org/2000/09/xmldsig#"
XENC_NS = "http://www.w3.org/2001/04/xmlenc#"
SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol"


class KeyMaterial:
    def __init__(self, directory, name):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, f"{name}.example.org")]
        )
        self.certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2040, 1, 1, tzinfo=timezone.utc))
            .sign(self.key, hashes.SHA256())
        )
        self.key_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        self.cert_pem = self.certificate.public_bytes(serialization.Encoding.PEM)
        self.key_path = directory / f"{name}.key"
        self.cert_path = directory / f"{name}.crt"
        self.key_path.write_bytes(self.key_pem)
        self.cert_path.write_bytes(self.cert_pem)


class SpyKey:
    def __init__(self, key):
        self.key = key
        self.calls = 0

    def decrypt(self, ciphertext, padding):
        self.calls += 1
        return self.key.decrypt(ciphertext, padding)


class FakeConfig:
    xmlsec_binary = None
    crypto_backend = "xmlsec1"
    only_use_keys_in_metadata = False
    metadata = None
    entityid = SP_ENTITY_ID
    accepted_time_diff = 300
    extension_schema = {}
    attribute_converters = ac_factory()
    encryption_keypairs = []
    enc_key_files = []
    cert_handler_extra_class = None
    generate_cert_info = False
    tmp_cert_file = None
    tmp_key_file = None
    validate_certificate = False
    delete_tmpfiles = True

    def __init__(self, cert_path, key_path):
        self.cert_file = str(cert_path)
        self.key_file = str(key_path)

    def getattr(self, attr, default):
        return getattr(self, attr, default)


@pytest.fixture(scope="module")
def material(tmp_path_factory):
    directory = tmp_path_factory.mktemp("strict-decrypt")
    return {
        "signing": KeyMaterial(directory, "signing"),
        "encryption_a": KeyMaterial(directory, "encryption-a"),
        "encryption_b": KeyMaterial(directory, "encryption-b"),
    }


@pytest.fixture(scope="module")
def backend():
    return _xmlsec_backend()


_BACKEND = None


def _xmlsec_backend():
    global _BACKEND
    if _BACKEND is None:
        _BACKEND = CryptoBackendXmlSec1(get_xmlsec_binary())
    return _BACKEND


def _assertion_xml(
    signing,
    assertion_id="assertion-1",
    audience=SP_ENTITY_ID,
    recipient=ACS,
    signed=True,
):
    assertion = factory(
        saml.Assertion,
        version="2.0",
        id=assertion_id,
        issue_instant=time_util.instant(),
        issuer=saml.Issuer(text=IDP_ENTITY_ID),
        subject=saml.Subject(
            name_id=saml.NameID(
                text=f"user-{assertion_id}",
                format=saml.NAMEID_FORMAT_TRANSIENT,
            ),
            subject_confirmation=[
                saml.SubjectConfirmation(
                    method=saml.SCM_BEARER,
                    subject_confirmation_data=saml.SubjectConfirmationData(
                        recipient=recipient,
                        not_on_or_after=time_util.in_a_while(days=1),
                    ),
                )
            ],
        ),
        conditions=saml.Conditions(
            not_before=time_util.instant(),
            not_on_or_after=time_util.in_a_while(days=1),
            audience_restriction=[
                saml.AudienceRestriction(audience=[saml.Audience(text=audience)])
            ],
        ),
        authn_statement=[
            saml.AuthnStatement(
                authn_instant=time_util.instant(),
                session_index="session-1",
                authn_context=saml.AuthnContext(
                    authn_context_class_ref=saml.AuthnContextClassRef(
                        text="urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
                    )
                ),
            )
        ],
        attribute_statement=do_attribute_statement({"mail": [f"{assertion_id}@example.org"]}),
    )
    if signed:
        assertion.signature = pre_signature_part(
            assertion_id,
            read_cert_from_file(str(signing.cert_path), "pem"),
            1,
        )

    xml = str(assertion)
    if signed:
        xml = _xmlsec_backend().sign_statement(
            xml,
            ASSERTION_NODE,
            str(signing.key_path),
            assertion_id,
        )
    return xml


def _rsa_padding(key_transport):
    if key_transport == RSA_1_5:
        return asymmetric_padding.PKCS1v15()
    return asymmetric_padding.OAEP(
        mgf=asymmetric_padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None,
    )


def _encrypt_content(plaintext, session_key, content_algorithm):
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if content_algorithm in (AES128_CBC, AES256_CBC):
        padder = symmetric_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        iv = os.urandom(16)
        encryptor = Cipher(algorithms.AES(session_key), modes.CBC(iv)).encryptor()
        return iv + encryptor.update(padded) + encryptor.finalize()
    raise AssertionError(f"Test helper does not support {content_algorithm}")


def _session_key_length(content_algorithm):
    return 16 if content_algorithm == AES128_CBC else 32


def _b64(value):
    return base64.b64encode(value).decode("ascii")


def _cipher_data(value):
    return (
        f"<xenc:CipherData><xenc:CipherValue>{_b64(value)}"
        "</xenc:CipherValue></xenc:CipherData>"
    )


def _key_info_xml(
    key_name=KEY_ID,
    certificate=None,
):
    parts = []
    if key_name is not None:
        parts.append(f"<ds:KeyName>{key_name}</ds:KeyName>")
    if certificate is not None:
        cert_body = (
            certificate.public_bytes(serialization.Encoding.PEM)
            .decode("ascii")
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .replace("\n", "")
        )
        parts.append(f"<ds:X509Data><ds:X509Certificate>{cert_body}</ds:X509Certificate></ds:X509Data>")
    if not parts:
        return ""
    return f"<ds:KeyInfo>{''.join(parts)}</ds:KeyInfo>"


def _encrypted_key_xml(
    key_material,
    session_key,
    *,
    key_id="EK1",
    recipient=ACS,
    key_transport=RSA_OAEP_MGF1P,
    key_name=KEY_ID,
    references=(),
    include_certificate=False,
    ciphertext=None,
):
    if ciphertext is None:
        ciphertext = key_material.certificate.public_key().encrypt(
            session_key, _rsa_padding(key_transport)
        )
    reference_xml = ""
    if references:
        reference_xml = (
            "<xenc:ReferenceList>"
            + "".join(
                f'<xenc:DataReference URI="#{reference}"/>'
                for reference in references
            )
            + "</xenc:ReferenceList>"
        )
    return (
        f'<xenc:EncryptedKey Id="{key_id}" Recipient="{recipient}">'
        f'<xenc:EncryptionMethod Algorithm="{key_transport}"/>'
        f"{_key_info_xml(key_name, key_material.certificate if include_certificate else None)}"
        f"{reference_xml}"
        f"{_cipher_data(ciphertext)}"
        "</xenc:EncryptedKey>"
    )


def _encrypted_data_xml(
    plaintext,
    key_material,
    *,
    data_id="ED1",
    content_algorithm=AES128_CBC,
    contained_key=True,
    session_key=None,
    key_xml=None,
    key_id="EK1",
):
    if session_key is None:
        session_key = os.urandom(_session_key_length(content_algorithm))
    ciphertext = _encrypt_content(plaintext, session_key, content_algorithm)
    if key_xml is None and contained_key:
        key_xml = _encrypted_key_xml(key_material, session_key, key_id=key_id)
    key_info = (
        f"<ds:KeyInfo>{key_xml}</ds:KeyInfo>"
        if contained_key and key_xml is not None
        else ""
    )
    return (
        f'<xenc:EncryptedData Id="{data_id}" '
        f'Type="{XENC_NS}Element">'
        f'<xenc:EncryptionMethod Algorithm="{content_algorithm}"/>'
        f"{key_info}"
        f"{_cipher_data(ciphertext)}"
        "</xenc:EncryptedData>"
    )


def _encrypted_assertion(encrypted_data_xml):
    return f"<saml:EncryptedAssertion>{encrypted_data_xml}</saml:EncryptedAssertion>"


def _encrypted_assertion_with_keys(encrypted_data_xml, *encrypted_keys):
    return f"<saml:EncryptedAssertion>{''.join(encrypted_keys)}{encrypted_data_xml}</saml:EncryptedAssertion>"


def _response_xml(inner_xml, response_id="response-1"):
    return (
        f'<samlp:Response xmlns:samlp="{SAMLP_NS}" xmlns:saml="{SAML_NS}" '
        f'xmlns:ds="{DS_NS}" xmlns:xenc="{XENC_NS}" '
        f'ID="{response_id}" Version="2.0" IssueInstant="{time_util.instant()}" '
        f'Destination="{ACS}">'
        f"<saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>"
        f'<samlp:Status><samlp:StatusCode Value="{samlp.STATUS_SUCCESS}"/></samlp:Status>'
        f"{inner_xml}"
        "</samlp:Response>"
    )


def _policy(
    encryption_key,
    *,
    allowed_algorithms=((RSA_OAEP_MGF1P, AES128_CBC),),
    expected_recipient=ACS,
    expected_assertion_count=1,
    require_assertion_signature=False,
    key_id=KEY_ID,
    key_object=None,
    certificate=None,
):
    return StrictDecryptionConfig(
        allowed_algorithms=allowed_algorithms,
        keys=[
            DecryptionKey(
                key_id,
                key_object if key_object is not None else encryption_key.key_pem,
                certificate
                if certificate is not None
                else encryption_key.cert_pem,
            )
        ],
        expected_recipient=expected_recipient,
        expected_assertion_count=expected_assertion_count,
        require_assertion_signature=require_assertion_signature,
    )


def _signed_response(inner_xml, signing, backend, response_id="response-1"):
    response = samlp.response_from_string(_response_xml(inner_xml, response_id))
    response.signature = pre_signature_part(
        response_id,
        read_cert_from_file(str(signing.cert_path), "pem"),
        1,
    )
    return backend.sign_statement(
        str(response),
        RESPONSE_NODE,
        str(signing.key_path),
        response_id,
    )


def _authn_response(response_xml, signing, material, policy, want_assertions_signed=True):
    sec = sigver.security_context(
        FakeConfig(material["signing"].cert_path, material["signing"].key_path)
    )
    response = AuthnResponse(
        sec,
        ac_factory(),
        SP_ENTITY_ID,
        [ACS],
        {},
        300,
        asynchop=False,
        allow_unsolicited=True,
        want_assertions_signed=want_assertions_signed,
        allow_unknown_attributes=True,
        strict_decryption=policy,
    )
    response.loads(response_xml, decode=False, origxml=response_xml)
    return response


def test_strict_decrypts_signed_assertion_and_preserves_trace(material, backend):
    assertion_xml = _assertion_xml(material["signing"])
    data_xml = _encrypted_data_xml(assertion_xml, material["encryption_a"])
    response_xml = _response_xml(_encrypted_assertion(data_xml))

    result = decrypt_encrypted_assertions(
        response_xml, _policy(material["encryption_a"])
    )

    assert result.assertion_count == 1
    item = result.assertions[0]
    assert item.assertion_id == "assertion-1"
    assert item.encrypted_data_id == "ED1"
    assert item.encrypted_key_id == "EK1"
    assert item.key_id == KEY_ID
    assert item.raw_xml.decode("utf-8") == assertion_xml
    assert result.source_encrypted_ids == {0: "ED1"}
    assert result.assertion_by_id("assertion-1") is item
    assert "<saml:Assertion" not in result.decrypted_xml
    assert "Assertion" in result.decrypted_xml


def test_two_cross_referenced_encrypted_keys_are_not_mixed(material):
    assertion_a = _assertion_xml(material["signing"], assertion_id="assertion-a")
    assertion_b = _assertion_xml(material["signing"], assertion_id="assertion-b")

    session_a = os.urandom(16)
    session_b = os.urandom(16)

    # Key A contains session A but claims to authorise data B.  Key B contains
    # session B but claims to authorise data A.  Data A must not be decrypted
    # with the unauthorised key A.
    key_a = _encrypted_key_xml(
        material["encryption_a"],
        session_a,
        key_id="EK-A",
        key_name="key-a",
        references=("ED-B",),
    )
    key_b = _encrypted_key_xml(
        material["encryption_b"],
        session_b,
        key_id="EK-B",
        key_name="key-b",
        references=("ED-A",),
    )
    data_a = _encrypted_data_xml(
        assertion_a,
        material["encryption_a"],
        data_id="ED-A",
        session_key=session_a,
        contained_key=False,
    )
    data_b = _encrypted_data_xml(
        assertion_b,
        material["encryption_b"],
        data_id="ED-B",
        session_key=session_b,
        contained_key=False,
    )
    # Put both wrapping keys at response level; only their reference lists make
    # them usable.  Data A is therefore only authorised to use key B, which
    # carries session B and cannot decrypt A's ciphertext.
    inner = key_a + key_b + _encrypted_assertion(data_a) + _encrypted_assertion(data_b)
    response_xml = _response_xml(inner)

    policy = StrictDecryptionConfig(
        allowed_algorithms=((RSA_OAEP_MGF1P, AES128_CBC),),
        keys=[
            DecryptionKey("key-a", material["encryption_a"].key_pem),
            DecryptionKey("key-b", material["encryption_b"].key_pem),
        ],
        expected_recipient=ACS,
        expected_assertion_count=2,
    )
    with pytest.raises(StrictDecryptionError):
        decrypt_encrypted_assertions(response_xml, policy)


def test_sibling_encrypted_key_with_matching_reference_is_accepted(material):
    assertion_xml = _assertion_xml(material["signing"])
    session_key = os.urandom(16)
    data_xml = _encrypted_data_xml(
        assertion_xml,
        material["encryption_a"],
        data_id="ED-SIBLING",
        session_key=session_key,
        contained_key=False,
    )
    key_xml = _encrypted_key_xml(
        material["encryption_a"],
        session_key,
        key_id="EK-SIBLING",
        references=("ED-SIBLING",),
    )
    response_xml = _response_xml(
        _encrypted_assertion_with_keys(data_xml, key_xml)
    )

    result = decrypt_encrypted_assertions(
        response_xml, _policy(material["encryption_a"])
    )
    assert result.assertions[0].encrypted_key_id == "EK-SIBLING"


def test_duplicate_ids_are_rejected(material):
    assertion_xml = _assertion_xml(material["signing"])
    data_xml = _encrypted_data_xml(assertion_xml, material["encryption_a"])
    duplicated = data_xml.replace('Id="EK1"', 'Id="ED1"')
    response_xml = _response_xml(_encrypted_assertion(duplicated))

    with pytest.raises(DuplicateIdError):
        decrypt_encrypted_assertions(
            response_xml, _policy(material["encryption_a"])
        )


def test_wrong_recipient_fails_before_private_key_operation(material):
    spy = SpyKey(material["encryption_a"].key)
    assertion_xml = _assertion_xml(material["signing"])
    wrong_key = _encrypted_key_xml(
        material["encryption_a"],
        os.urandom(16),
        recipient="https://other.example.org/acs",
    )
    data_xml = _encrypted_data_xml(
        assertion_xml,
        material["encryption_a"],
        key_xml=wrong_key,
    )
    response_xml = _response_xml(_encrypted_assertion(data_xml))

    with pytest.raises(RecipientMismatchError):
        decrypt_encrypted_assertions(
            response_xml,
            _policy(material["encryption_a"], key_object=spy),
        )
    assert spy.calls == 0


def test_algorithm_downgrade_fails_before_private_key_operation(material):
    spy = SpyKey(material["encryption_a"].key)
    assertion_xml = _assertion_xml(material["signing"])

    # XML uses rsa-1_5 + AES-128-CBC, while the RP only allows OAEP/SHA-1 +
    # AES-128-CBC.  The private key must never be invoked.
    downgraded_key = _encrypted_key_xml(
        material["encryption_a"],
        os.urandom(16),
        key_transport=RSA_1_5,
    )
    data_xml = _encrypted_data_xml(
        assertion_xml,
        material["encryption_a"],
        key_xml=downgraded_key,
    )
    response_xml = _response_xml(_encrypted_assertion(data_xml))

    with pytest.raises(AlgorithmNotAllowedError):
        decrypt_encrypted_assertions(
            response_xml,
            _policy(material["encryption_a"], key_object=spy),
        )
    assert spy.calls == 0


def test_content_algorithm_downgrade_fails_before_private_key_operation(material):
    spy = SpyKey(material["encryption_a"].key)
    assertion_xml = _assertion_xml(material["signing"])
    data_xml = _encrypted_data_xml(
        assertion_xml,
        material["encryption_a"],
        content_algorithm=AES128_CBC,
    )
    response_xml = _response_xml(_encrypted_assertion(data_xml))

    with pytest.raises(AlgorithmNotAllowedError):
        decrypt_encrypted_assertions(
            response_xml,
            _policy(
                material["encryption_a"],
                allowed_algorithms=((RSA_OAEP_MGF1P, AES256_CBC),),
                key_object=spy,
            ),
        )
    assert spy.calls == 0


def test_external_reference_uri_is_rejected(material):
    assertion_xml = _assertion_xml(material["signing"])
    session_key = os.urandom(16)
    data_xml = _encrypted_data_xml(
        assertion_xml,
        material["encryption_a"],
        session_key=session_key,
        contained_key=False,
    )
    external_key = _encrypted_key_xml(
        material["encryption_a"],
        session_key,
        key_id="EK-EXTERNAL",
        references=(),
    ).replace(
        "</xenc:EncryptedKey>",
        '<xenc:ReferenceList><xenc:DataReference URI="#ED1"/></xenc:ReferenceList>'
        "</xenc:EncryptedKey>",
    )
    # Replace the local anchor with an absolute URI; strict mode must not
    # dereference it.
    external_key = external_key.replace(
        'URI="#ED1"', 'URI="https://attacker.example.org/key"'
    )
    response_xml = _response_xml(
        _encrypted_assertion(data_xml) + external_key
    )

    with pytest.raises(ExternalReferenceError):
        decrypt_encrypted_assertions(
            response_xml, _policy(material["encryption_a"])
        )


def test_signed_response_does_not_replace_required_inner_signature(material, backend):
    unsigned_assertion = _assertion_xml(material["signing"], signed=False)
    data_xml = _encrypted_data_xml(unsigned_assertion, material["encryption_a"])
    response_xml = _signed_response(
        _encrypted_assertion(data_xml), material["signing"], backend
    )
    policy = _policy(
        material["encryption_a"], require_assertion_signature=True
    )

    response = _authn_response(
        response_xml, material["signing"], material, policy
    )
    with pytest.raises(sigver.SignatureError):
        response.verify()

    assert response.assertions == []
    assert response.assertion is None
    assert response.name_id is None
    assert response.ava is None


def test_signed_response_and_signed_inner_assertion_succeed(material, backend):
    assertion_xml = _assertion_xml(material["signing"])
    data_xml = _encrypted_data_xml(assertion_xml, material["encryption_a"])
    response_xml = _signed_response(
        _encrypted_assertion(data_xml), material["signing"], backend
    )
    policy = _policy(
        material["encryption_a"], require_assertion_signature=True
    )

    response = _authn_response(
        response_xml, material["signing"], material, policy
    )
    assert response.verify() is response
    assert response.name_id.text == "user-assertion-1"
    assert response.ava["mail"] == ["assertion-1@example.org"]
    assert response.assertion.id == "assertion-1"
    assert response.decryption_trace is not None


def test_strict_mode_does_not_log_decrypted_content(material, backend, caplog):
    caplog.set_level(logging.DEBUG)
    assertion_xml = _assertion_xml(material["signing"])
    data_xml = _encrypted_data_xml(assertion_xml, material["encryption_a"])
    response_xml = _signed_response(
        _encrypted_assertion(data_xml), material["signing"], backend
    )
    policy = _policy(
        material["encryption_a"], require_assertion_signature=True
    )

    response = _authn_response(
        response_xml, material["signing"], material, policy
    )
    assert response.verify() is response
    assert "assertion-1@example.org" not in caplog.text
    assert "user-assertion-1" not in caplog.text


def test_response_factory_accepts_strict_policy(material, backend):
    assertion_xml = _assertion_xml(material["signing"])
    data_xml = _encrypted_data_xml(assertion_xml, material["encryption_a"])
    response_xml = _signed_response(
        _encrypted_assertion(data_xml), material["signing"], backend
    )
    policy = _policy(
        material["encryption_a"], require_assertion_signature=True
    )
    conf = FakeConfig(material["signing"].cert_path, material["signing"].key_path)

    response = response_factory(
        response_xml,
        conf,
        return_addrs=[ACS],
        outstanding_queries={},
        timeslack=300,
        decode=False,
        origxml=response_xml,
        asynchop=False,
        want_assertions_signed=True,
        strict_decryption=policy,
    )
    assert response.verify() is response
    assert response.name_id.text == "user-assertion-1"
    assert response.decryption_trace.assertion_by_id("assertion-1")


def test_one_valid_and_one_failing_assertion_leave_no_identity_cache(material, backend):
    valid_assertion = _assertion_xml(material["signing"], assertion_id="assertion-ok")
    valid_data = _encrypted_data_xml(
        valid_assertion, material["encryption_a"], data_id="ED-OK", key_id="EK-OK"
    )

    other_assertion = _assertion_xml(material["signing"], assertion_id="assertion-bad")
    wrong_recipient_key = _encrypted_key_xml(
        material["encryption_a"],
        os.urandom(16),
        key_id="EK-BAD",
        recipient="https://other.example.org/acs",
    )
    bad_data = _encrypted_data_xml(
        other_assertion,
        material["encryption_a"],
        data_id="ED-BAD",
        key_xml=wrong_recipient_key,
    )

    inner = _encrypted_assertion(valid_data) + _encrypted_assertion(bad_data)
    response_xml = _signed_response(inner, material["signing"], backend)
    policy = _policy(
        material["encryption_a"],
        expected_assertion_count=2,
        require_assertion_signature=True,
    )

    response = _authn_response(
        response_xml, material["signing"], material, policy
    )
    with pytest.raises(RecipientMismatchError):
        response.verify()

    assert response.assertions == []
    assert response.assertion is None
    assert response.name_id is None
    assert response.ava is None


def test_audience_failure_clears_decrypted_state(material, backend):
    assertion_xml = _assertion_xml(
        material["signing"], audience="https://other.example.org"
    )
    data_xml = _encrypted_data_xml(assertion_xml, material["encryption_a"])
    response_xml = _signed_response(
        _encrypted_assertion(data_xml), material["signing"], backend
    )
    policy = _policy(
        material["encryption_a"], require_assertion_signature=True
    )

    response = _authn_response(
        response_xml, material["signing"], material, policy
    )
    with pytest.raises(Exception):
        response.verify()
    assert response.assertions == []
    assert response.name_id is None
    assert response.ava is None
