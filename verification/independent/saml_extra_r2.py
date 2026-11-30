import json,pathlib,sys
import saml_contract as c
from saml2 import sigver
def build(m,assertions):
 parts=[]
 for index,xml in enumerate(assertions):
  parts.append(c.fixture._encrypted_assertion(c.fixture._encrypted_data_xml(xml,m['encryption_a'],data_id=f'ED-{index}',key_id=f'EK-{index}')))
 return c.fixture._signed_response(''.join(parts),m['signing'],c.fixture._xmlsec_backend())
m=c.material()
for name,kwargs in [('audience',{'audience':'https://unrelated.example.invalid'}),('subject-recipient',{'recipient':'https://unrelated.example.invalid/acs'})]:
 plain=c.fixture._assertion_xml(m['signing'],**kwargs);xml=build(m,[plain]);policy=c.fixture._policy(m['encryption_a'],require_assertion_signature=True)
 r=c.fixture._authn_response(xml,m['signing'],m,policy);r.conv_info={'entity_id':c.fixture.SP_ENTITY_ID}
 try:result=r.verify();denied=result is None
 except Exception:denied=True
 c.check(name+' denied',denied)
 c.check(name+' clears user and attributes',(r.name_id,r.ava),(None,None))
first=c.fixture._assertion_xml(m['signing'],assertion_id='first')
second=c.fixture._assertion_xml(m['signing'],assertion_id='second',audience='https://unrelated.example.invalid')
xml=build(m,[first,second]);r=c.fixture._authn_response(xml,m['signing'],m,c.fixture._policy(m['encryption_a'],expected_assertion_count=2,require_assertion_signature=True))
try:result=r.verify();denied=result is None
except Exception:denied=True
c.check('one valid and one invalid denied',denied)
c.check('multi-assertion failure clears user and attributes',(r.name_id,r.ava),(None,None))
c.check('multi-assertion failure clears accepted assertions',r.assertions,[])
pathlib.Path(sys.argv[1]).write_text(json.dumps({'checks':c.checks,'passed':sum(x['passed'] for x in c.checks),'failed':sum(not x['passed'] for x in c.checks)},indent=2,default=str))
print('Summary:',sum(x['passed'] for x in c.checks),'passed')
