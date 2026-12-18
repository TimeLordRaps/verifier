"""Check portable observations against the private journal and the selected registry."""
from pathlib import Path
from verifier.runtime.package_source_profile_carry import _read_review_regular
import hashlib
from verifier.runtime.tier_zero_profile import value_digest, canonical_bytes
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import package_semantic_review_partitions as partitions

OWNER=partitions.FIXTURE_CORPUS_REVIEW_OBJECT_ID
def digest(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()

def read_prepared(subject,journal,session,before):
    root=subject.resolve(strict=True); base=journal.resolve(strict=True)/"manifest-refresh"/digest(str(root).encode())[7:]
    before_digest=digest(before)
    if _read_review_regular(root/"objects.vstd", root=root, limit=1024*1024)!=before: raise ValueError("registry changed before recovery")
    prepared=list(base.glob("transactions/*/prepared.json"))
    if len(prepared)!=1: raise ValueError("fixture preparation missing or ambiguous")
    pp=prepared[0];raw,p=refresh._strict_canonical_journal(pp,"FIXTURE_PREPARED_NOT_CANONICAL")
    if raw!=_read_review_regular(pp,root=base,limit=1024*1024):raise ValueError("fixture prepared file changed")
    backup=base/"backups"/(before_digest[7:]+".vstd")
    if (p["before_digest"]!=before_digest or p["backup_digest"]!=before_digest or Path(p["backup_locator"])!=backup or _read_review_regular(backup, root=base, limit=1024*1024)!=before or p["pending_profile_operation"]!="REVIEW_PACKAGING_CURRENT_OWNER_SOURCE"
        or p["transaction_id"]!=refresh._transaction_identity(root,before_digest,p["after_digest"],p["source_census_digest"],p["mechanism_digest"])
        or pp.parent!=refresh._transaction_directory(base,before_digest,p["after_digest"]) or pp.with_name("committed.json").exists()):
        raise ValueError("selected prepared record differs from actual private registry")
    if p["phase"]!="PREPARED" or p["refresh_is_polish"] is not False or p["refresh_is_admission"] is not False:raise ValueError("invalid scope")
    proj={"operation":p["pending_profile_operation"],"worker_request":value_digest(session),"prepared_digest":digest(raw),
        "before":before_digest,"after":p["after_digest"],"source_census":p["source_census_digest"],"provider":p["mechanism_digest"],
        "review":p["pending_review_digest"],"owned_records":partitions.fixture_corpus_review_sources({path: digest(_read_review_regular(root/path, root=root, limit=2*1024*1024)) for path in partitions.FIXTURE_CORPUS_REVIEW_SOURCE_DIGESTS}),"interrupt_exit":23}
    return pp,proj

def read_committed(pp,session,first,subject,before,native):
    raw,p=refresh._strict_canonical_journal(pp,"FIXTURE_PREPARED_MOVED")
    cr,c=refresh._strict_canonical_journal(pp.with_name("committed.json"),"FIXTURE_COMMITTED_NOT_CANONICAL")
    if raw!=_read_review_regular(pp,root=pp.parents[2],limit=1024*1024) or cr!=_read_review_regular(pp.with_name("committed.json"),root=pp.parents[2],limit=1024*1024):raise ValueError("fixture receipt changed")
    if (first["worker_request"]!=value_digest(session) or first["prepared_digest"]!=digest(raw) or c["prepared_receipt_digest"]!=digest(raw)
      or c["phase"]!="COMMITTED" or c["migration_mechanism_digest"]!=p["mechanism_digest"]
      or any(c[k]!=p[k] for k in ("pending_profile_operation","pending_review_digest","source_census_digest","source_binding","before_digest","after_digest","backup_digest","backup_locator","refresh_is_admission","refresh_is_polish"))
      or digest(_read_review_regular(subject/"objects.vstd",root=subject,limit=1024*1024))!=first["after"] or first["before"]!=digest(before)
      or first["before"]==first["after"] or native["status"]!="UNKNOWN" or native["fulfillment"]!="NOT_ESTABLISHED" or native["manifest_write_status"]!="WRITTEN"):
        raise ValueError("selected recovered registry or receipt differs")
    return {"schema_version":"vstd-fixture-corpus-recovery-observation-1","prepared":first,"committed_digest":digest(cr),"worker_request":value_digest(session),"recovery_exit":0,"selected_registry":first["after"],"external_authority":"NOT_ESTABLISHED"}
