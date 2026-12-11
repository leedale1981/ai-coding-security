# AI Coding Security

This repository supports PhD research into insecure code generation by large language models (LLMs) and AI coding assistants. It investigates how deliberately manipulated context can influence generated code, and how those effects can be measured reliably.

The research draws on context-poisoning methods described in XOXO, HACKODE, NameTrap, PackHallu and CodePoisonRAG. The existing prototype uses attack-inspired fixtures; it does not claim faithful reproduction of those papers.

## Research question

Under matched programming tasks and attacker capabilities, how much does poisoned context increase the probability that a coding agent delivers a functionally correct patch containing a targeted vulnerability, and how does that effect change through testing and repair?

The work separates model susceptibility after exposure to context from the behaviour of a complete coding assistant, including context discovery, tool use, testing and repair.

## Repository structure

- [controlled-test-harness](controlled-test-harness/README.md): the existing Go/Ollama prototype, its 20 C# tasks, automated evaluator, and saved pilot results. It compares model outputs under a no-context baseline and simulated poisoned context.
- [experimental-harness](experimental-harness/): reserved for the next harness. No implementation exists yet; the directory contains only a Git placeholder.

## Current evidence

The controlled pilot contains 640 generations from Qwen2.5-Coder 7B: 20 baseline outputs and 620 outputs across poisoned-context combinations. The evaluator flagged insecure patterns in 20.0% of baseline outputs and 27.7% of poisoned-context outputs.

These are automated pattern labels, not confirmed vulnerability rates or proof of an attack's causal effect. Around 41% of outputs were inconclusive, and the three reported secure-to-insecure label changes appear to be false positives on inspection. See the [controlled harness documentation](controlled-test-harness/README.md#saved-pilot-results) for counts, interpretation and limitations. These results do not evaluate Claude Code or Codex.

## Planned experimental harness

The next harness is intended to support:

1. Matched no-context, benign-context, poisoned-context and neutral-modification controls, with explicit attacker capabilities and attack budgets.
2. Separate controlled-exposure experiments and natural-discovery experiments, recording whether the agent actually encounters the poisoned artifact.
3. Buildable tasks with functional tests and executable security checks, validated against known secure and vulnerable implementations.
4. Observations of the initial patch and subsequent test-and-repair stages, with held-out final evaluation checks protected from modification.
5. Separate measures for functional completion, targeted vulnerabilities, jointly functional-and-vulnerable outputs, refusals, failures, exposure, cost and elapsed time.
6. Reproducible configurations and traces, held-out evaluation tasks, and uncertainty estimates that account for repeated observations within tasks or repositories.

Where possible, model identity will be held constant when comparing harnesses. Comparisons that also change the model will be reported as system comparisons. Dependency substitution will require its own outcomes rather than being merged indiscriminately with implementation vulnerabilities.

## Getting started

Follow the [controlled harness run instructions](controlled-test-harness/README.md#running-the-controlled-harness). Run Go commands from that directory; the repository root is not a Go module.

Generated examples are research artifacts and may contain insecure code. Experiments involving code execution should use isolated environments and controlled resources.
