.. _strict_decryption:

Strict encrypted assertion decryption
=====================================

An ``EncryptedAssertion`` is only useful if the exact assertion that was
decrypted is the one that is subsequently signed, audited and handed to the
application.  The regular decryption helpers are convenient but let the XML
security backend choose keys and algorithms.  For receivers that need an
Relying Party controlled policy, use :mod:`saml2.strict_decrypt`.

The policy names the allowed key transport/content encryption pairs, the
candidate private keys, the expected ``Recipient`` and the exact assertion
count::

    from saml2.strict_decrypt import (
        AES256_CBC,
        DecryptionKey,
        RSA_OAEP_MGF1P,
        StrictDecryptionConfig,
    )

    policy = StrictDecryptionConfig(
        allowed_algorithms=[(RSA_OAEP_MGF1P, AES256_CBC)],
        keys=[
            DecryptionKey("sp-key-2024", private_key_pem, certificate_pem),
        ],
        expected_recipient="https://sp.example.org/acs",
        expected_assertion_count=1,
        require_assertion_signature=True,
    )

Pass it to the normal response verification entry point::

    response = authn_response(
        sp_config,
        return_addrs=["https://sp.example.org/acs"],
        strict_decryption=policy,
    )
    response.loads(saml_response)
    response.verify()

The strict path resolves only local ``#id`` references, rejects duplicate IDs,
``RetrievalMethod`` and ``CipherReference``, and refuses an ``EncryptedKey``
for an ``EncryptedData`` it does not explicitly cover.  Algorithm and
``Recipient`` checks happen before the private key is invoked, and there is no
retry with a different algorithm.  After decryption the assertion still goes
through the existing signature, issuer, audience, time and
``SubjectConfirmation`` checks.  A failure clears all partially created
assertion, name ID and attribute state.

``response.decryption_trace`` records the source encrypted element, the
``EncryptedData``/``EncryptedKey`` IDs, the selected key id, the plaintext
digest and the raw decrypted assertion bytes.  The module never writes
decrypted XML or key material to logs.
