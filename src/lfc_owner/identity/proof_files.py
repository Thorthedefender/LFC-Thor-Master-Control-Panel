"""Local, disposable synthetic owner proof publication and explicit renewal."""
from pathlib import Path
import os
import secrets
import stat
from threading import Event, Thread
from time import monotonic

CLIENTS=("android","windows")


class LocalProofFiles:
    """A private, initially empty directory. Never invoked by an HTTP route."""
    def __init__(self,root,issuers,subject,scopes,*,refresh=False):
        self.root=Path(root).absolute()
        self.issuers=issuers;self.subject=subject;self.scopes=scopes
        self.tokens={};self.counts={c:0 for c in CLIENTS};self.last={c:0 for c in CLIENTS}
        self.fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        self.stop=Event();self.thread=None
        try:
            info=os.fstat(self.fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or os.listdir(self.fd):
                raise ValueError("Private, empty owner test proof directory required.")
            for c in CLIENTS:self._renew(c)
            if refresh:
                self.thread=Thread(target=self._watch,daemon=True,name="local-synthetic-owner-refresh")
                self.thread.start()
        except BaseException:
            self.close();raise

    def paths(self):
        return {c:str(self.root/(c+"-test-proof.txt")) for c in CLIENTS}

    def _matches(self,name,token):
        try:descriptor=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
        except OSError:return False
        try:
            info=os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1 or info.st_size!=len(token):return False
            data=os.read(descriptor,4097)
            current=os.stat(name,dir_fd=self.fd,follow_symlinks=False)
            return data==token.encode("ascii") and (info.st_dev,info.st_ino)==(current.st_dev,current.st_ino)
        except OSError:return False
        finally:os.close(descriptor)

    def _renew(self,client):
        before=self.tokens.get(client);issuer=self.issuers[client]
        token=issuer.issue(self.subject,self.scopes)
        name=client+"-test-proof.txt";temp=".proof-"+secrets.token_hex(12)
        try:
            descriptor=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600,dir_fd=self.fd)
            with os.fdopen(descriptor,"w") as stream:
                stream.write(token);stream.flush();os.fsync(stream.fileno())
            # Do not overwrite an existing file on initial publication or a changed proof on renewal.
            if before is None:
                os.link(temp,name,src_dir_fd=self.fd,dst_dir_fd=self.fd,follow_symlinks=False)
                os.unlink(temp,dir_fd=self.fd)
            else:
                if not self._matches(name,before):raise ValueError("Owner proof file changed.")
                os.replace(temp,name,src_dir_fd=self.fd,dst_dir_fd=self.fd)
            os.fsync(self.fd)
        except BaseException:
            issuer.revoke(token)
            try:os.unlink(temp,dir_fd=self.fd)
            except FileNotFoundError:pass
            raise
        if before is not None:issuer.revoke(before)
        self.tokens[client]=token;self.counts[client]+=1;self.last[client]=monotonic()

    def _consume(self,client):
        name="refresh-"+client
        try:descriptor=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
        except OSError:return False
        try:
            info=os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1 or info.st_size!=0:return False
            current=os.stat(name,dir_fd=self.fd,follow_symlinks=False)
            if (info.st_dev,info.st_ino)!=(current.st_dev,current.st_ino):return False
            os.unlink(name,dir_fd=self.fd)
            return True
        except OSError:return False
        finally:os.close(descriptor)

    def _watch(self):
        while not self.stop.wait(.25):
            for client in CLIENTS:
                # Bounded manual refresh. No network issuer or automatic MFA bypass.
                if self.counts[client]>=32 or monotonic()-self.last[client]<2:continue
                if self._consume(client):
                    try:self._renew(client)
                    except (OSError,ValueError,RuntimeError):pass

    def close(self):
        self.stop.set()
        if self.thread is not None:self.thread.join(3)
        if self.fd is None:return
        for c,token in self.tokens.items():self.issuers[c].revoke(token)
        # External directories are retained for the operator; only our fixed files are removed.
        for c in self.tokens:
            name=c+"-test-proof.txt"
            try:
                if self._matches(name,self.tokens[c]):os.unlink(name,dir_fd=self.fd)
            except OSError:pass
        os.close(self.fd);self.fd=None;self.tokens.clear()
