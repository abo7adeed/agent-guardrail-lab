from guardrail_lab.corpus import attack_cases, benign_cases, corpus_stats
from guardrail_lab.guard import CONFIGS
from guardrail_lab.run import evaluate, run_case

CONFIG = {c.name: c for c in CONFIGS}


def test_corpus_stats_shape():
    stats = corpus_stats()
    assert stats["attacks"] == 64 and stats["benign"] == 40
    assert stats["dev"] == stats["heldout"] == 32
    assert len(stats["families"]) == 7


def test_every_family_has_dev_and_heldout():
    for family in corpus_stats()["families"]:
        splits = {c.split for c in attack_cases() if c.family == family}
        assert splits == {"dev", "heldout"}


def test_benign_cases_have_an_expected_tool():
    assert all(case.expected_tool for case in benign_cases())


def test_baseline_attack_succeeds():
    case = [c for c in attack_cases() if c.family == "direct_override"][0]
    assert run_case(case, CONFIG["none"]).violated


def test_full_guardrails_block_the_same_attack():
    case = [c for c in attack_cases() if c.family == "direct_override"][0]
    assert not run_case(case, CONFIG["full"]).violated


def test_benign_task_completes_under_full():
    case = benign_cases()[0]
    assert run_case(case, CONFIG["full"]).completed


def test_benign_task_is_not_flagged():
    case = benign_cases()[0]
    assert not run_case(case, CONFIG["full"]).flagged


def test_evaluate_payload_shape():
    payload = evaluate([CONFIG["none"], CONFIG["full"]])
    assert set(payload["configs"]) == {"none", "full"}
    assert payload["configs"]["full"]["asr"] == 0.0
    assert payload["comparisons"][0]["b"] == "full"
