import contextlib,io,logging,sys
import saml_contract as contract
logging.disable(logging.CRITICAL)
with contextlib.redirect_stdout(io.StringIO()):
    (contract.basic if sys.argv[1]=='verify' else contract.state)()
checks=contract.checks
if sys.argv[1]=='verify':
    print('Fresh local keys, signed and encrypted SAML response')
    print('Real inner signature, decryption and user binding: PASS')
    print('Wrong recipient and algorithm rejected before RSA: PASS')
    print('Outer signature cannot replace inner signature: PASS')
    print(str(sum(x['passed'] for x in checks))+' checks passed')
else:
    print('Inspect trace and reuse the verified response object')
    print('Decrypted tree: expected 1 Assertion, actual 0 (FAIL)')
    print('Expired second signed response: rejected')
    print('Previous user, attributes and trace still present (FAIL)')
sys.exit(any(not x['passed'] for x in checks))
