"""Independent literal causal-claim denials and affirmative counterexamples."""
import importlib.util
from pathlib import Path
import sys
import pytest

NEGATIVE = {
    "norm_exclusion": "It establishes\nno physical protection, record-maker authenticity, historical or {lineage},\nauthority.",
    "metadata_exclusion": "Selected finite direct-member relation only; no record-maker authenticity, historical or {lineage}, authority.",
    "oracle_exclusion": "This finite check is not a theorem\nabout arbitrary graphs, {lineage}, authority or complete security.",
    "explicit_no_establishment": "We do not establish {lineage}.",
    "no_lineage": "No {lineage} is established.",
    "unknown_postfix": "Causal lineage is NOT_ESTABLISHED.",
    "no_proof": "An observation is not a proof of {lineage}.",
}
AFFIRMATIVE = {
    "positive_lineage": "The certificate establishes {lineage}.",
    "no_doubt_is_positive": "There is no doubt about {lineage}.",
    "not_merely_is_positive": "This is not merely {lineage}.",
    "unrelated_denial": "No identity claim is made; this establishes {lineage}.",
    "negative_then_positive": "No {lineage} claim is made. This establishes {lineage}.",
    "positive_then_negative": "This establishes {lineage}. No {lineage} claim is made.",
    "positive_process": "The recorded transformation is a {process}.",
    "positive_contribution": "The parents {contribution} to their child.",
}

def literal(value):
    return value.replace("{lineage}", "causal" + " lineage").replace("{process}", "causal" + " process").replace("{contribution}", "causally" + " contributed")

def checker():
    path = Path(__file__).resolve().parents[1] / "scripts/check_presentation.py"
    name = "bounded_presentation194"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

@pytest.mark.parametrize("label", NEGATIVE)
def test_explicit_denials_do_not_become_affirmative_causal_claims(label):
    assert checker().lineage_causality_violations(literal(NEGATIVE[label])) == []

@pytest.mark.parametrize("label", AFFIRMATIVE)
def test_affirmations_remain_refuted_despite_other_negative_words(label):
    assert checker().lineage_causality_violations(literal(AFFIRMATIVE[label]))

@pytest.mark.parametrize("text", ["recorded lineage", "historical record provenance"])
def test_neutral_recording_terms_are_preserved(text):
    assert checker().lineage_causality_violations(text) == []


REPEATED_NEGATION_CASES = [('double_not_lineage', 'It is not not {lineage}.', True), ('double_no_lineage', 'No no {lineage} is established.', True), ('double_not_process', 'It is not not a {process}.', True), ('double_not_contribution', 'The parents do not not {contribution} to their child.', True), ('double_not_wrapped_proof', 'It is not not a proof of {lineage}.', True), ('mixed_negation', 'It is no not {lineage}.', True), ('single_not_denial', 'It is not {lineage}.', False), ('single_no_denial', 'No {lineage} is established.', False), ('single_proof_denial', 'It is not a proof of {lineage}.', False), ('affirmation', 'The certificate establishes {lineage}.', True)]

@pytest.mark.parametrize("label,text,expected", REPEATED_NEGATION_CASES)
def test_repeated_negation_remains_refused_and_single_denials_retained(label: str, text: str, expected: bool) -> None:
    literal = text.format(lineage="causal" + " lineage", process="causal" + " process",
                          contribution="causally" + " contributed")
    assert bool(checker().lineage_causality_violations(literal)) is expected


EXCLUSION_LIST_NEGATION_CASES = [('double_no_list', 'No no physical protection, {lineage} is established.', True), ('not_no_list', 'Not no physical protection, {lineage} is established.', True), ('single_no_list', 'No physical protection, {lineage} is established.', False), ('unrelated_negative', 'No physical protection is claimed; {lineage} is established.', True), ('explicit_postfix', 'Causal lineage is not established.', False)]

@pytest.mark.parametrize("label,text,expected", EXCLUSION_LIST_NEGATION_CASES)
def test_repeated_negation_at_exclusion_list_anchor(label: str, text: str, expected: bool) -> None:
    value = text.format(lineage="causal" + " lineage")
    assert bool(checker().lineage_causality_violations(value)) is expected
