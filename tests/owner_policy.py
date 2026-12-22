"""Owner proof, session expiry and step-up tests through actual Foundation evidence."""
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.identity import OwnerTrust,OwnerBinding,OwnerTestIssuer
        from lfc_foundation.values import new_id
        from lfc_owner.identity.sessions import OwnerSessions,OwnerDenied,CLIENTS
        class PolicyTests(unittest.TestCase):
            def test_expiry_and_stepup_and_no_implicit_scope(self):
                now=[1000];clock=lambda:now[0]
                issuer="https://owner.synthetic.invalid";actor,subject,org,event,device=(new_id() for _ in range(5))
                cfg=Config(profile="test");trust={c:OwnerTrust(issuer,a,"urn:lfc:test:owner-mfa") for c,a in CLIENTS.items()}
                issuers={c:OwnerTestIssuer(cfg,p,clock=clock) for c,p in trust.items()}
                class Directory:
                    def resolve(self,i,s):return OwnerBinding(actor,True) if (i,s)==(issuer,subject) else None
                owner=OwnerSessions(cfg,trust,issuers,Directory(),org,event,clock=clock)
                read=issuers["windows"].issue(subject,"owner.status.read")
                with self.assertRaises(OwnerDenied):owner.enroll("windows",read,org,event,device)
                proof=issuers["windows"].issue(subject,"owner.status.read owner.device.enroll owner.device.revoke owner.action.preview")
                owner.enroll("windows",proof,org,event,device)
                session=owner.open("windows",proof,org,event,device)["session"]
                self.assertEqual(owner.step_up("windows",proof,org,event,device,session)["state"],"fresh")
                with self.assertRaises(OwnerDenied):owner.require_target_read("windows",proof,org,event,device,session)
                with self.assertRaises(OwnerDenied):owner.require_update_read("windows",proof,org,event,device,session)
                now[0]=1061
                self.assertEqual(owner.status("windows",proof,org,event,device,session)["state"],"verified")
                with self.assertRaises(OwnerDenied):owner.step_up("windows",proof,org,event,device,session)
                with self.assertRaises(OwnerDenied):owner.revoke("windows",proof,org,event,device,session)
                renewed=issuers["windows"].issue(subject,"owner.status.read owner.action.preview")
                self.assertEqual(owner.step_up("windows",renewed,org,event,device,session)["state"],"fresh")
                now[0]=1300
                with self.assertRaises(OwnerDenied):owner.status("windows",renewed,org,event,device,session)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PolicyTests))
        return 0 if result.wasSuccessful() else 1

if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
