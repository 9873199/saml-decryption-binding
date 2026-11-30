import argparse,hashlib,json,pathlib,sys,tempfile,xml.etree.ElementTree as ET
HERE=pathlib.Path(__file__).resolve().parent;SOURCE=HERE.parent/'replay-source'
sys.path.insert(0,str(SOURCE/'tests'));sys.path.insert(0,str(SOURCE/'src'))
import test_45_strict_decryption as fixture
from saml2 import samlp,sigver
from saml2.strict_decrypt import decrypt_encrypted_assertions,RecipientMismatchError,AlgorithmNotAllowedError
checks=[]
def check(name,actual,expected=True):
 checks.append(dict(name=name,actual=actual,expected=expected,passed=actual==expected))
 print(('PASS' if actual==expected else 'FAIL')+' '+name+': '+str(actual),flush=True)
def material():
 d=pathlib.Path(tempfile.mkdtemp(prefix='keys-',dir=HERE))
 return {name:fixture.KeyMaterial(d,name) for name in ['signing','encryption_a','encryption_b']}
def envelope(m,*,signed_assertion=True):
 plain=fixture._assertion_xml(m['signing'],signed=signed_assertion)
 inner=fixture._encrypted_assertion(fixture._encrypted_data_xml(plain,m['encryption_a']))
 xml=fixture._signed_response(inner,m['signing'],fixture._xmlsec_backend())
 return plain,xml
def basic():
 m=material();plain,xml=envelope(m);policy=fixture._policy(m['encryption_a'],require_assertion_signature=True)
 r=fixture._authn_response(xml,m['signing'],m,policy)
 check('signed encrypted response validates',r.verify() is r)
 check('business subject from decrypted assertion',r.name_id.text,'user-assertion-1')
 check('business attributes',r.ava.get('mail'),['assertion-1@example.org'])
 trace=r.decryption_trace;check('original XML retained',trace.original_xml,xml)
 check('exact decrypted bytes linked',trace.assertions[0].raw_xml.decode(),plain)
 check('decrypted digest',trace.assertions[0].plaintext_sha256,hashlib.sha256(plain.encode()).hexdigest())
 check('business assertion is verified object',r.assertion is trace.assertions[0].assertion)
 for mode in ['recipient','algorithm']:
  spy=fixture.SpyKey(m['encryption_a'].key)
  cfg=fixture._policy(m['encryption_a'],key_object=spy,expected_recipient='https://wrong.example.invalid' if mode=='recipient' else fixture.ACS,
    allowed_algorithms=((fixture.RSA_OAEP_MGF1P,fixture.AES256_CBC),) if mode=='algorithm' else ((fixture.RSA_OAEP_MGF1P,fixture.AES128_CBC),))
  try:decrypt_encrypted_assertions(xml,cfg)
  except (RecipientMismatchError,AlgorithmNotAllowedError):check(mode+' rejected',True)
  else:check(mode+' rejected',False)
  check(mode+' rejected before private operation',spy.calls,0)
 _,xml=envelope(m,signed_assertion=False);r=fixture._authn_response(xml,m['signing'],m,policy)
 try:r.verify()
 except sigver.SignatureError:check('outer signature cannot replace inner',True)
 else:check('outer signature cannot replace inner',False)
 check('signature failure clears state',(r.name_id,r.ava,r.assertion),(None,None,None))

def state():
 m=material();_,xml=envelope(m);policy=fixture._policy(m['encryption_a'],require_assertion_signature=True)
 r=fixture._authn_response(xml,m['signing'],m,policy);assert r.verify() is r
 trace=r.decryption_trace;tree=ET.fromstring(trace.decrypted_xml)
 ns={'saml':fixture.SAML_NS}
 check('decrypted tree has one direct Assertion',len(tree.findall('saml:Assertion',ns)),1)
 check('decrypted tree has no EncryptedAssertion',len(tree.findall('saml:EncryptedAssertion',ns)),0)
 # A separately signed second message fails at the outer-response time gate.
 response=samlp.response_from_string(xml);response.issue_instant='2000-01-01T00:00:00Z'
 expired=fixture._xmlsec_backend().sign_statement(str(response),fixture.RESPONSE_NODE,str(m['signing'].key_path),response.id)
 r.loads(expired,decode=False,origxml=expired)
 check('expired second response rejected',r.verify() is None)
 check('failed reuse has no subject',r.name_id is None)
 check('failed reuse has no attributes',r.ava is None)
 check('failed reuse has no previous trace',r.decryption_trace is None)

if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['basic','state']);ap.add_argument('--output');a=ap.parse_args()
 (basic if a.mode=='basic' else state)()
 report={'checks':checks,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks)}
 if a.output:pathlib.Path(a.output).write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('Summary:',report['passed'],'passed,',report['failed'],'failed')
 sys.exit(bool(report['failed']))
