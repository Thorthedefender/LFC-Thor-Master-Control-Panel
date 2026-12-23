"""Optional independently pinned, registered device/IPv6 owner provider boundary."""
from threading import RLock
from lfc_foundation.config import Config
from lfc_foundation.connector import OwnerRequest,OwnerRequestProof
from lfc_foundation.identity import IdentityError
from lfc_foundation.identity.owner_device import OwnerDevice,OwnerDeviceGate
from lfc_foundation.values import decode_canonical
from .provider import OwnerIdentityProvider,ROUTE
from .sessions import CLIENTS
from .bound_level0 import BoundLevel0, ROUTE as LEVEL0_ROUTE, COMMANDS as LEVEL0_COMMANDS
from .bound_bench_check import BoundBenchCheck, ROUTE as CHECK_ROUTE, COMMANDS as CHECK_COMMANDS


class BoundOwnerProvider:
    """Test-only local inventory, injected by trusted operator.

    Existing provider still performs current scope/session/action authorization.
    A transport must supply its observed peer from the socket, never a header.
    """
    def __init__(self,config,provider,inventory):
        if (type(config) is not Config or config.profile!="test" or type(provider) is not OwnerIdentityProvider
                or type(inventory) not in (tuple,list) or not 2<=len(inventory)<=64):
            raise ValueError("Explicit registered synthetic owner device inventory required.")
        by={client:[] for client in CLIENTS}
        device_ids=set();key_ids=set()
        for row in inventory:
            if (type(row) is not OwnerDevice or row.device_id in device_ids or row.fingerprint in key_ids
                    or row.audience not in CLIENTS.values()):
                raise ValueError("Unique approved owner device and key required.")
            device_ids.add(row.device_id);key_ids.add(row.fingerprint)
            by[next(c for c,a in CLIENTS.items() if row.audience==a)].append(row)
        self.provider=provider;self.config=config;self.inventory={row.device_id:row for row in inventory}
        self.gates={client:OwnerDeviceGate(config,provider.sessions.validators[client],rows)
                    for client,rows in by.items()}
        self.proof=OwnerRequestProof(self.gates)
        self._peers={row.device_id:row.ipv6 for row in inventory}
        self._peer_lock=RLock();self.level0=None;self.bench_check=None

    def configure_level0(self,*,devices=None,promotions=None):
        """Trusted local synthetic injection; never a network command."""
        with self._peer_lock:
            if self.level0 is not None:raise ValueError("Level 0 adapters already configured")
            self.level0=BoundLevel0(self,devices,promotions)

    def configure_bench_check(self,actions):
        """Trusted test-host injection only, not a remote configuration command."""
        with self._peer_lock:
            if self.bench_check is not None:raise ValueError("Bench check already configured")
            self.bench_check=BoundBenchCheck(self,actions)

    def _scope(self,path,raw):
        request=OwnerRequest(path,raw)
        route=ROUTE.fullmatch(path) or LEVEL0_ROUTE.fullmatch(path) or CHECK_ROUTE.fullmatch(path)
        if not route:
            raise IdentityError("OWNER_REQUEST_DENIED","Owner route denied.")
        client,org,event,device,command=route.groups()
        if (org,event)!=(self.provider.sessions.org,self.provider.sessions.event):
            raise IdentityError("OWNER_REQUEST_DENIED","Owner scope denied.")
        return request,client,device,command

    def challenge(self,peer,token,path,raw):
        with self._peer_lock:
            self._scope(path,raw)
            return self.proof.challenge(peer,token,path,raw)

    def invoke(self,peer,token,path,raw,challenge_id,signature):
        with self._peer_lock:return self._invoke(peer,token,path,raw,challenge_id,signature)

    def _invoke(self,peer,token,path,raw,challenge_id,signature):
        try:
            _,client,device,command=self._scope(path,raw)
            exact=self.proof.authorize(peer,token,path,raw,challenge_id,signature)
            if command in CHECK_COMMANDS:
                if self.bench_check is None:return 503,{"code":"UNAVAILABLE"}
                return self.bench_check.invoke(exact,token)
            if command in LEVEL0_COMMANDS:
                if self.level0 is None:return 503,{"code":"UNAVAILABLE"}
                return self.level0.invoke(exact,token)
            status,result=self.provider.invoke(exact.request.path,token,decode_canonical(exact.request.body))
            if command=="revoke" and status==200 and result=={"state":"revoked"}:
                self.gates[client].revoke(device)
                with self._peer_lock:
                    self._peers.pop(device,None)
                    self.inventory.pop(device,None)
            return status,result
        except (IdentityError,ValueError):
            return 403,{"code":"DEVICE_PROOF_DENIED"}
        except Exception:
            return 503,{"code":"UNAVAILABLE"}

    @property
    def registered_peers(self):
        with self._peer_lock:return frozenset(self._peers.values())

    def allows_peer(self,peer):
        return peer in self.registered_peers
