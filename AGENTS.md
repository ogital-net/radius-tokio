# Agent Instructions

These instructions apply throughout this repository.

## Required Reading

Before making changes, read and follow:

- [CONTRIBUTING.md](CONTRIBUTING.md) for development conventions.

## Comments

Comments must describe current behavior, constraints, or rationale, not carry change history. Do not add notes about what code used to do, replacement narratives, dated change notes, or commented-out obsolete implementations. Use version control for change history. Update or remove stale comments when changing the behavior they describe.

## ASCII

Use ASCII in code and comments. Use plain hyphens and straight quotes instead of em dashes, en dashes, smart quotes, or decorative Unicode. Non-ASCII content should appear only when explicitly required by the task, such as necessary text data or test fixtures; keep surrounding code and comments ASCII.

## Schema Migrations

This repository is in active pre-release development. Until told otherwise, make schema changes directly in the initial migration rather than adding incremental migrations or preserving compatibility with unshipped schemas.

## Checks and Invariants

Trust dependencies and internal components to uphold their contracts. Write checks that enforce consumer and trust boundaries, and avoid cluttering code with defensive guards for scenarios that cannot happen in practice.

## Small Scratch Buffers

Prefer stack-allocated arrays over heap allocations for small (< 256 byte) scratch buffers when the size is known at compile time.

## Documentation

Write documentation so it sounds like a sharp, natural human wrote it. Keep every fact, claim, and nuance, and preserve my original voice.

Cut and fix these common AI tells:
- Overused buzzwords and clichés (e.g., "delve," "leverage," "seamless," "robust," "game-changer," "tapestry," "landscape," "testament," "in today's fast-paced world," "it's important to note").
- Formulaic transitions and throat-clearing ("Moreover," "Furthermore," "Ultimately," "In conclusion," "Here's why that matters").
- Symmetrical, overly neat lists or "not X, it's Y" contrast tricks ("It's not just about X; it's about Y").
- Inflated or melodramatic framing ("journey," "unlock," "elevate," "crucial," "pivotal").

Style rules:
- Use plain, direct verbs and everyday words.
- Vary sentence length naturally—mix short, punchy lines with longer ones.
- Keep it specific and concrete instead of vague or salesy.
- Do not add new facts or soften direct points.

## Optimizations

- **Unnecessary clones**: Scrutinize expensive uses of `clone()` (i.e. for
  `String`s, not for `Arc`s). Look out for subtle copies, e.g. from `chunks()`
  or a `to_*()` instead of `into_*()`. Is it necessary to copy the data? Can we
  move the data instead?
- **Unnecessary locks**: Scrutinize any use of `Mutex<>`. Do multiple threads
  really need to access this data? Could we avoid locks with a different model?
- **String operations**: Do not use `format!()` for string concatenation.
  Prefer `String::with_capacity()` + `push_str()` when lengths are known. 

## Safety & Error Handling

- **Unsafe Code:** Prefer safe code but unsafe is allowed and even encouraged
  *if* used where an invariant is proven, e.g. an input is contractually specified
  to be ASCII or to ensure bounds checking is not performed multiple times. 
- **Error Handling:** Prefer `Result<>` over a panic *unless* the error indicates
  an application state that should be loudly fatal. If an invariant is
  known, (e.g. a builder always returns a valid configuration, or the service
  always returns a message with presence), it is fine to `expect()`, and often
  preferable to returning an error that can't arise.

## Rigor & Correctness

- **Reject "Code Poetry":** Dismantle complex abstractions used for simple
  tasks. Prefer simplicity over cleverness.
- **Scrutinize Edge Cases:** Always consider failure modes (network failures,
  unexpected inputs). Do not assume a perfect world.
- **Expose Hidden Costs:** Question new dependencies or patterns that add
  significant boilerplate for minimal gain.