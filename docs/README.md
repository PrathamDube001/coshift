# Documentation

This directory contains the architecture, audit, review, and development
records for Kimiko. Documents are preserved as historical evidence; paths and
status statements inside older reports reflect the checkout at the time they
were written.

## Architecture

- [M1.3 isolation capability investigation](architecture/M1.3-isolation-capability-investigation.md)
- [M1.4 capability probe qualification](architecture/M1.4-capability-probe-qualification.md)
- [M1.4.3.1 isolation threat model](architecture/M1.4.3.1-isolation-threat-model.md)

## Audits and Reviews

- [M0.1-M0.5 independent security audit](audits/M0/AUDIT_REPORT.md)
- [M0.1-M0.5 remediation report](audits/M0/REMEDIATION_REPORT.md)
- [M1.4 independent security audit](audits/M1.4-independent-security-audit.md)
- [M1.4.1 probe hardening report](audits/M1.4.1-probe-hardening-report.md)
- [M1.4.2 evidence contract integrity report](audits/M1.4.2-evidence-contract-integrity-report.md)
- [M1.4.3.1.1 review findings resolution](audits/M1.4.3.1.1-review-findings-resolution.md)
- [M1.5.0 comprehensive CLI audit](audits/M1.5.0/M1.5.0-comprehensive-cli-audit.md)
- [M1.5.1 analysis integration audit](audits/M1.5.1/M1.5.1.5-analysis-integration-audit.md)
- [M1.5.1 review remediation](audits/M1.5.1/M1.5.1.5-review-remediation-report.md)
- [M1.5.2.1 apply security test report](audits/M1.5.2/M1.5.2.1-apply-security-test-report.md)
- [M1.5.2.1 final review report](audits/M1.5.2/M1.5.2.1-final-review-report.md)
- [M1.5.2.1 review remediation](audits/M1.5.2/M1.5.2.1-review-remediation-report.md)
- [Archived source-review ZIPs](audits/source-reviews/README.md)

## Development

- [Implementation reports](development/implementation-reports/)
- [Historical development archive](development/archive/README.md)

## LIST_TO_SET_IN Qualification Notes

`LIST_TO_SET_IN`, `SET_COMP`, `LOOP_TO_COMP`, and `DICT_COMP` are
production-qualified (`stable`) and enabled by default. `LIST_TO_SET_IN` remains
restricted to the literal-only domain below; `SET_COMP` is restricted to the
literal iterable, hashable constant element, and literal condition domain
enforced by its safety analysis; `LOOP_TO_COMP` is restricted to a literal
iterable with a pure element expression; `DICT_COMP` is restricted to the
literal-pair, dead-target domain documented below. The other three
transformation rules remain quarantined and default-disabled.

### Accepted domain

- Exactly one `In` or `NotIn` comparison.
- A list literal comparator containing at least three elements.
- A constant left operand.
- List elements restricted to constants or recursively supported tuples of
  constants.
- Calls, names, attributes, subscripts, unary expressions, comprehensions,
  custom objects, and non-literal containers are outside the accepted domain.
- A comment overlapping the candidate list prevents transformation.

### Known behavior

- `ast.unparse` may normalize literal spelling, for example `1e400` to
  `1e309`; the normalized literal preserves the same value and membership
  behavior.
- Two textually identical membership expressions on the same line may result
  in only the first occurrence being transformed. This is a partial
  optimization, not a semantic change.
- Some otherwise hashable expressions, such as tuple left operands and
  negative numeric literals, are conservatively rejected.

The rule is restricted to its verified literal-only domain. It is not
universally safe for arbitrary Python objects.

## DICT_COMP Qualification Notes

`DICT_COMP` is production-qualified (`stable`) and enabled by default only
within the following statically verified domain. It is not universally
behavior-equivalent for arbitrary loops, mappings, or surrounding scopes.

### Accepted domain

- Adjacent `d = {}` initialization and synchronous `for k, v in iterable:`
  loop whose body is exactly `d[k] = v`.
- The initialization must be an empty built-in dict literal. `dict()` is
  rejected because the name may be shadowed and may return a custom mapping.
- `d`, `k`, and `v` must be pairwise distinct names.
- `k` and `v` must not already be bound or shadowed in the relevant enclosing
  scope, and nested functions, lambdas, or classes must not capture `k`, `v`,
  or `d`.
- Neither loop variable may be loaded, deleted, or augmented outside the loop.
- The target `d` must be dead after the loop: it may only be rebound, not
  loaded, deleted, augmented, aliased, returned, or observed through a nested
  scope.
- The iterable must be a literal list or tuple display whose elements are
  two-element tuple or list displays of hashable constants.
- The assigned value must be exactly the bare loop value name `v`.
- Async loops are rejected because they cannot be shown to complete without an
  exception that would expose partial mutation.

### Known behavior and limitations

- The static guarantee does not model runtime namespace introspection
  (`locals`, `globals`, `vars`, `dir`, `eval`, `exec`, or frame inspection).
- Concurrent observation of the relevant bindings is not modeled.
- Resource-exhaustion and interruption behavior (`MemoryError`,
  `KeyboardInterrupt`, garbage-collection timing) is not modeled.
- Name-based lexical checks are conservative and may reject unrelated uses of
  the same name.
- Negative numeric literals are conservatively rejected because they parse as
  unary expressions rather than constants.

The rule is restricted to its verified literal-only, dead-target domain. It is
not universally safe for arbitrary Python objects or arbitrary loop bodies.

## Status

`LIST_TO_SET_IN`, `SET_COMP`, `LOOP_TO_COMP`, and `DICT_COMP` are
production-qualified, stable, and enabled by default within their documented
narrow domains. The other three transformation rules remain quarantined and
default-disabled, dynamic verification is deferred, and no production isolation
backend or approval manifest is shipped. Historical PASS
verdicts in audit documents apply to the specific milestone and scope described
in each report.
