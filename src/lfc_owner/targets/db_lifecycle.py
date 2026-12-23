"""Fixed synthetic source paths and atomic replacement, never arbitrary database access."""
from pathlib import Path
from hashlib import sha256
import os
import stat
from ..identity.sessions import OwnerDenied

DATABASE = "reg.sqlite3"
ABSENT_DIGEST = sha256(b"LFC disposable synthetic fixture absent v1").hexdigest()
ABSENT = {"schema_version":0,"schema_sha256":ABSENT_DIGEST,
          "content_sha256":ABSENT_DIGEST,"integrity":"absent"}
BASELINE = "synthetic-only"
UPDATED = "synthetic-updated"
BACKUP_MAX_AGE = 300


def protected(path, *, directory=False):
    s=path.lstat()
    valid=stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1
    if not valid or s.st_uid != os.geteuid() or s.st_mode & 0o077:
        raise OwnerDenied("Unsafe disposable fixture path")
    return s


def exists(root, source):
    protected(root,directory=True)
    try:protected(source,directory=True)
    except FileNotFoundError:return False
    # Missing file in existing directory is ambiguous, not permission to recreate.
    protected(source/DATABASE)
    if {item.name for item in source.iterdir()} != {DATABASE}:
        raise OwnerDenied("Unexpected disposable fixture members")
    return True


def durable_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def install(root, staged, source, *, replacing):
    if not exists(root,staged) or exists(root,source)!=replacing:
        raise OwnerDenied("Fixture state changed before installation")
    # Replacement is one atomic rename of a closed, verified database file.
    if replacing:
        os.replace(staged/DATABASE,source/DATABASE)
        durable_directory(source)
        staged.rmdir()
    else:
        os.rename(staged,source)
    durable_directory(root)


def quarantine(root, source, destination):
    if not exists(root,source) or os.path.lexists(destination):
        raise OwnerDenied("Cannot quarantine fixture")
    os.rename(source,destination)
    durable_directory(root)
