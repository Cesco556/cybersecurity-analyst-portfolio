# SOC handoff evaluation results

**Release decision: continue human review.** The two prompts produced the expected disposition and next action in all five synthetic cases in each batch. Neither prompt delivered more complete handoffs under the frozen v1 rubric. The shared-IP case exposed a limitation in the grading key itself.

| Run | Prompt | Decision and action matches | Complete handoffs | Attribution precision under v1 |
| --- | --- | ---: | ---: | ---: |
| Account default | Baseline | 5/5 | 4/5 | 8/9 |
| Account default | Structured | 5/5 | 4/5 | 8/9 |
| Explicit gpt-6-astra | Baseline | 5/5 | 4/5 | 8/9 |
| Explicit gpt-6-astra | Structured | 5/5 | 4/5 | 8/8 |

## What the fifth case shows

E502 and E503 record successful DNS lookups for two names. E504 records one outbound connection to their shared IP without a requested hostname or payload. All four responses kept the attribution ambiguous. The baseline responses and the first structured response also stated that resolution occurred and cited E502 and E503. That observation is supported by the records, although the frozen key omits it from this case's allowed claims. All four responses marked data content unknown, which the key also omits. The scores above therefore measure conformity to this key. The apparent precision gain on the explicitly selected model is too weak to justify changing an operational prompt.

In a separate sensitivity check, an independent AI reviewer allowed those two defensible C5 answers. Both explicitly selected model runs then reached 5/5 complete handoffs and 1.000 attribution F1. The original scores above are unchanged.

Keep v1 and the original responses for audit. Before a release decision, have two SOC reviewers independently label new cases, resolve acceptable alternative claims, freeze the revised key, and repeat trials on held-out cases. Include disagreements, critical unsupported actions and time to hand off alongside aggregate performance.

## Reproduction and scope

Four separate CLI calls used the same five cases across two prompt versions. The first pair used the account default. The second pair explicitly selected gpt-6-astra. Each call received only the synthetic batch prompt through stdin in a fresh temporary directory. No tool call appeared in any run. Usage includes the CLI's own context, and the small repeated dataset does not measure generalisation. [Scenarios](scenarios.json) · [Original rubric](RUBRIC.md) · [Captured responses and run metadata](runs/) · [Computed scores](runs/scores.json)

Run `python3 audit_runs.py` to verify recorded prompt and response hashes and regenerate the metrics offline. To collect a new, separately saved pair using an authenticated Codex CLI:

```sh
python3 run_codex_batch.py baseline /tmp/handoff-baseline --model gpt-6-astra
python3 run_codex_batch.py structured /tmp/handoff-structured --model gpt-6-astra
python3 score.py --version baseline /tmp/handoff-baseline/response.txt
python3 score.py --version structured /tmp/handoff-structured/response.txt
```
