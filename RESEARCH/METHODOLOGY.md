# Research Methodology

This document describes the general approach followed when conducting
security research under this project. It is intentionally written at a
conceptual level: it explains *how* findings are investigated and handled,
not the specific technical steps used to trigger any particular issue.

## 1. Scope Definition

Before any testing begins, the scope is defined explicitly: which system,
which environment, and under what authorization. 

## 2. Reconnaissance and Observation

Initial work focuses on understanding how the Lliurex system is configured and how its
components interact — services, permissions, exposed interfaces — without
attempting to alter or compromise anything. This phase is about building an
accurate model of the system, not about causing effects.

## 3. Hypothesis Formation

Based on observed configuration and behavior, specific hypotheses are formed
about where a weakness might exist. Each hypothesis is evaluated for
plausibility before any verification step is taken.

## 4. Controlled Verification

The goal of verification is confirmation — once a finding is confirmed,
further escalation is evaluated against necessity.

## 5. Evidence Classification

All evidence gathered is classified immediately upon collection into three
tiers:

- **Public** — safe to describe without enabling reproduction.
- **Restricted** — requires sanitization or vendor coordination before any
  public mention.
- **Confidential** — never leaves the private research record (credentials,
  internal identifiers, raw logs, exact paths and code, personally
  identifiable information).

## 6. Risk Assessment

Each confirmed finding is assessed for:

- **Likelihood** — how easily the issue could be triggered by others.
- **Impact** — what an attacker could realistically achieve.
- **Scope of exposure** — how many systems or users are plausibly affected.

This assessment determines both the urgency of any notification and how the
finding is described publicly, if at all.

## 7. Documentation

Findings are documented in a structured, reproducible-reasoning format
(background, objective, category, implications, risk, remediation concepts,
lessons learned).

## 8. Responsible Communication

If a finding affects software or systems beyond the research environment
itself, communication follows the project's
[Responsible Disclosure Policy](RESPONSIBLE-DISCLOSURE.md) rather than this
methodology document.
