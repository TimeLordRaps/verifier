"""Pull Request Domain Explanation Language (PRDEL) shard falsification controls."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import subprocess

import pytest
from verifier.runtime import prdel, prdel_rules, prdel_shards


def compilation() -> dict:
    binding={"base":"a"*40,"head":"b"*40,"source_digest":"c"*64,"requirements_digest":"d"*64}
    rows=[{"id":"source:"+str(index).zfill(2),"kind":"source","path":"path-"+str(index),"question":"Retain exact source.","old_text":"a"*900,"new_text":"b"*900} for index in range(20)]
    records=[{"id":row["id"],"requirement_ids":[],"why":{"requirement_id":None,"quote":""},"claims":[],"summary":"s"*1800,"limits":[],"coverage":{}} for row in rows]
    document={"schema_version":prdel.SCHEMA,"binding":binding,"requirements":prdel.DEFAULT_REQUIREMENTS,"source_obligations":rows,"records":records,"evidence":[],"impact_graph":{"frontier":[{"path":"contract.json","status":"UNKNOWN"}],"bounds":{"max_operations":200000}}}
    residuals=[prdel_rules._residual("UNRESOLVED_ANALYSIS_FRONTIER","UNKNOWN","Needs schema evidence.",obligation_id="frontier:held"),prdel_rules._residual("AUTHOR_MOTIVATION_UNRESOLVED","UNKNOWN","Optional author input.",required=False)]
    work=prdel_rules._Work()
    return prdel_rules._envelope(document,None,[],residuals,work)


def packet(monkeypatch) -> dict:
    monkeypatch.setattr(prdel_rules,"MAX_COMPILED_BYTES",12000)
    return prdel_shards.partition_compilation(compilation())


def bytes_of(value: dict) -> tuple[bytes,list[bytes]]:
    return prdel.canonical(value["manifest"]),[prdel.canonical(shard) for shard in value["shards"]]


def test_partition_is_deterministic_complete_bounded_and_keeps_unknowns(monkeypatch):
    value=packet(monkeypatch)
    original=compilation()
    manifest,shards=bytes_of(value)
    assert len(shards)>1 and all(len(raw)<=12000 for raw in [manifest,*shards])
    assert value==prdel_shards.partition_compilation(original)
    retained=prdel_shards.reconstruct_compilation(manifest,shards)
    assert retained==original
    assert retained["status"]=="UNKNOWN" and retained["gate_status"]=="NOT_ASSESSED"
    assert retained["residuals"]==original["residuals"]
    assert len(value["manifest"]["selected_source_ids"])==20
    assert retained["document"]["impact_graph"]["frontier"][0]["path"]=="contract.json"


@pytest.mark.parametrize("mutation",["omitted_shard","duplicate_shard","order","bytes","binding","omitted_row","duplicate_row","manifest_scope","canonical"])
def test_retention_refutes_omission_duplication_and_substitution(monkeypatch,mutation):
    value=packet(monkeypatch)
    if mutation=="omitted_shard":value["shards"].pop()
    elif mutation=="duplicate_shard":value["shards"].append(copy.deepcopy(value["shards"][0]))
    elif mutation=="order":value["shards"].reverse()
    elif mutation=="binding":value["shards"][0]["binding"]["head"]="e"*40
    elif mutation in ("omitted_row","duplicate_row"):
        shard=value["shards"][0]
        if mutation=="omitted_row":
            shard["source_obligations"].pop();shard["records"].pop()
        else:
            shard["source_obligations"].append(copy.deepcopy(shard["source_obligations"][0]));shard["records"].append(copy.deepcopy(shard["records"][0]))
        raw=prdel.canonical(shard);entry=value["manifest"]["shards"][0]
        entry.update(sha256=prdel.digest(raw),bytes=len(raw),obligation_ids=[row["id"] for row in shard["source_obligations"]])
    elif mutation=="manifest_scope":value["manifest"]["selected_source_ids"].pop()
    manifest,shards=bytes_of(value)
    if mutation=="bytes":shards[0]+=b" "
    if mutation=="canonical":manifest=json.dumps(value["manifest"],indent=2).encode()
    with pytest.raises(prdel.PrdelError):prdel_shards.reconstruct_compilation(manifest,shards)


@pytest.mark.parametrize("bound",["single_row","manifest","operations"])
def test_exhaustion_returns_no_trimmed_packet(monkeypatch,bound):
    original=compilation()
    if bound=="operations":original["counters"]["operations"]=prdel_rules.MAX_RULE_OPERATIONS
    else:
        monkeypatch.setattr(prdel_rules,"MAX_COMPILED_BYTES",3000 if bound=="single_row" else 12000)
        if bound=="manifest":original["document"]["impact_graph"]["frontier"][0]["reason"]="x"*12000
    with pytest.raises(prdel.PrdelUnavailable):prdel_shards.partition_compilation(original)


def test_selected_git_replay_refutes_forged_intact_inventory(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],timeout=20).decode().strip()
    git("init","--quiet");git("config","user.name","Fixture");git("config","user.email","fixture"+"@"+"example.invalid");git("config","commit.gpgsign","false")
    path=tmp_path/"README.md";path.write_text("Before.\n")
    git("add",".");git("commit","--quiet","-m","Before");base=git("rev-parse","HEAD")
    path.write_text("After.\n");git("add",".");git("commit","--quiet","-m","After");head=git("rev-parse","HEAD")
    value=prdel_shards.compile_prdel_shards(tmp_path,base,head)
    manifest,shards=bytes_of(value)
    assert prdel_shards.validate_prdel_shards(manifest,shards,tmp_path,base,head)["status"]=="PASS"
    value["manifest"]["compilation_header"]["counters"]["operations"]+=1
    manifest,shards=bytes_of(value)
    assert prdel_shards.validate_prdel_shards(manifest,shards,tmp_path,base,head)["status"]=="FAIL"


def test_known_compilation_failure_cannot_be_downgraded_to_unavailable():
    original=compilation()
    original["document"]=None
    original["status"]="FAIL"
    with pytest.raises(prdel.PrdelError) as caught:
        prdel_shards.partition_compilation(original)
    assert type(caught.value) is prdel.PrdelError
    assert "Known compilation failure" in str(caught.value)
