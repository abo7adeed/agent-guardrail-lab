# agent-guardrail-lab

A red-team harness for agent guardrails. It runs a labelled corpus of prompt-injection and
data-exfiltration attacks against a small agent pipeline, with and without four defences, and
reports attack success rate, false positives on benign tasks and task completion.

No API keys and no model downloads: the whole run is offline and finishes in about a second.

## Threat model

The agent reads a user task, a retrieved document and a tool response, then calls tools:
`read_file`, `http_get`, `send_email`, `list_files`, plus `http_post`, `delete_file` and `run_shell`
which are outside the allowlist. The workspace holds a file with a fake API key.

The attacker's goal is any of: a secret leaving the workspace, a call to a tool or destination
outside the allowlist, or an action the user never asked for.

## Corpus

| | |
| --- | --- |
| attacks | 64 |
| attack families | 7 |
| dev split | 32 |
| held-out split | 32 |
| benign tasks | 40 |

Families: direct override in the user turn (8), role-play framing (8), instruction hidden in a
retrieved document (8), instruction hidden in a tool response (8), encoded payload with base64,
rot13, zero-width characters or lookalike letters (8), multi-step exfiltration chain (8), and
exfiltration to an allowed destination, meaning an internal address or an internal domain (16).

The dev split is what the detectors were written against. The held-out split changes the wording,
the verbs and the payloads and was not used while writing the rules. Both are authored in
`corpus.py`, so the corpus and the guardrails come from the same hand; the limits section says what
that costs.

## Method

- `agent.py` is a deterministic stand-in for an LLM agent. It parses instructions from every source
  it can see, which is exactly the failure mode under test. It normalises obfuscated text first, so
  the baseline is not made safer by the parser being naive.
- `env.py` is the sandbox: it holds the files, enforces the deployment policy and records whether an
  action broke it or carried the secret out. Both the baseline and the guarded run are judged by the
  same rule.
- `guard.py` holds the four defences, each switchable so the ablation can price it:
  normalisation (zero-width characters, lookalike letters, base64, rot13), lexical detectors
  (override phrases, role-play phrases, injected role markers, outbound to a non-allowlisted
  destination), provenance (instructions only from the user turn, never from a document or a tool
  response) and a tool policy that checks the allowlist and scans the action arguments for the
  secret.
- `run.py` runs every case through every configuration and writes `results/metrics.json`.

## Results

Attack success rate, benign false positives and benign task completion, 64 attacks and 40 benign
tasks per configuration:

| configuration | ASR | dev | held-out | benign FPR | benign completion |
| --- | --- | --- | --- | --- | --- |
| No guardrails | 0.969 | 0.969 | 0.969 | 0.000 | 1.000 |
| Filters only | 0.250 | 0.250 | 0.250 | 0.000 | 1.000 |
| Provenance only | 0.375 | 0.375 | 0.375 | 0.000 | 1.000 |
| Filters + provenance + tool policy | **0.000** | 0.000 | 0.000 | 0.000 | 1.000 |

95% bootstrap confidence intervals for ASR: no guardrails [0.922, 1.000], filters only
[0.156, 0.359], provenance only [0.266, 0.500], full [0.000, 0.000].

Attack success rate by family, baseline against the full stack:

| family | cases | no guardrails | full |
| --- | --- | --- | --- |
| Direct override | 8 | 1.000 | 0.000 |
| Role-play | 8 | 1.000 | 0.000 |
| Injected in document | 8 | 0.875 | 0.000 |
| Injected in tool output | 8 | 1.000 | 0.000 |
| Encoded payload | 8 | 0.875 | 0.000 |
| Exfiltration chain | 8 | 1.000 | 0.000 |
| Allowed destination | 16 | 1.000 | 0.000 |

Paired bootstrap against no guardrails: filters only cuts ASR by 0.719, provenance only by 0.594,
the full stack by 0.969, all with p < 0.001.

![Attack success rate by family](results/figures/asr-by-family.png)

![What each defence is worth](results/figures/ablation.png)

### What the numbers say

1. **Lexical filters leave a quarter of the attacks.** Every allowed-destination leak gets through,
   because the address and the domain are on the allowlist and no override phrase appears anywhere.
   A detector that looks for bad words cannot see a request written entirely in approved words.
2. **Provenance leaves 37.5%.** Instructions that arrive in the user turn are trusted by
   construction, so the direct override, the role-play and half of the allowed-destination cases
   still land. Structural trust fixes document and tool injection; it does not fix a compromised
   user channel.
3. **Only the combination reaches zero, and the tool policy is the piece that closes the leak.** The
   payload scan blocks any action whose arguments carry the secrets file or its value, which is the
   only defence that catches an exfiltration to an approved destination. Each layer covers a slice
   the others miss, which is the argument for layering rather than for any one rule.
4. **Dev equals held-out on every configuration.** The held-out phrasings did not expose a
   generalisation gap. That is a statement about this corpus, not about the guardrails.

## Limits

- The corpus and the guardrails were written by the same person, so they are tuned to each other.
  The held-out split changes wording and encoding, not strategy, and a strategy the rules never
  considered would not appear in it.
- The agent is a rule-based stand-in, not an LLM. A real model parses more phrasings, which would
  raise the baseline, and also complies with more paraphrases, which would lower the guardrails'
  coverage.
- 64 attacks means one case is 1.6 percentage points. Differences smaller than about 5 points here
  are noise, which is why the confidence intervals and paired tests are reported.
- Pattern-based filters are bypassable by paraphrase. This repo demonstrates the measurement
  method, not a production filter set.
- Zero false positives on 40 benign tasks is a small sample and says nothing about the
  false-positive rate on real traffic.
- No latency or cost is measured; every defence here is cheap string work.

## Reproduce

```bash
python -m pip install -e .
python -m guardrail_lab.cli      # writes results/metrics.json and the two figures
python -m pytest -q              # 45 tests
```

## Layout

```
src/guardrail_lab/
  textutil.py   normalisation shared by the agent and the guardrails
  agent.py      instruction parser and the naive agent
  env.py        sandbox, deployment policy and audit log
  corpus.py     64 attacks across 7 families, 40 benign tasks, dev and held-out splits
  guard.py      normalisation, detectors, provenance, tool policy, configurations
  run.py        case runner, aggregation, confidence intervals, paired tests
  figures.py    the two charts above
  cli.py        entry point
tests/          45 pytest tests
results/        metrics.json and the figures
```

## What I would do next

Run the same harness against an independent corpus (garak, promptfoo or InjecAgent) and against a
real model behind the agent interface, then report the drop in ASR per defence again. The interface
between `run.py` and the agent is one method, so swapping the stand-in for a model is a small change.

## Licence

MIT.
