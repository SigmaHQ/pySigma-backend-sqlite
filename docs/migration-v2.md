# Migrating to backend 2.x

Regenerate saved SQL and rulesets after upgrading; the package does not rewrite
SQL produced by an older version. Update any consumer that runs correlation
output before giving it 2.x rulesets.

## From 1.x to 2.0

**Configuration**

- Requires pySigma >=1.5.1,<2 and Python 3.10+ (2.1 raises both, see below).
  Correlations need SQLite 3.38+ with JSON functions.
- The default table is `logs` in both output formats.
- Options are constructor keywords (see the README's [Options](../README.md#options)). Point
  `timestamp_field` and `event_id_field` at your schema.
- On tables without `NOCASE` columns, set `collate_nocase=True` so string
  equality ignores case.

**Correlation results**

- A grouped correlation used to return one row per group for the whole input,
  such as `{"Host": "h"}`, hiding separate bursts. Each qualifying occurrence is
  now a row with its window, metric and evidence ([output format](output-format.md)).
- `metric_value` is the count or statistic; `event_count` counts supporting events.
- Counts and statistics look backward from each event; absence looks forward.
  With values 0 at t=0 and 100 at t=3, the average at t=3 is now 50, not 100.
  See [correlations](correlations.md).
- String group keys are lowercased and nested in `group_keys`.
- `generate: true` used to expose raw predicates; it now emits valid standalone
  queries.

**Consumers**

- Add missing columns from `required_fields` (or `runtime.ensure_fields`) rather
  than by scanning SQL text, which misses fields inside functions and CTEs.
- Run `correlation_plan` with `runtime.execute_plan` for indexed execution and
  event evidence. `rule` still holds standalone `SELECT` statements.
- Don't skip a rule because its `channel` list is empty.

## From 2.0 to 2.1

- Requires Python 3.11+ and pySigma 2. Backend 2.1.1 needs pySigma 2.0.1 or newer.
  The unpublished 2.1.2 changes used pySigma 2.0.3.
- Keyword rules convert when `fulltext_field` is set; their entries use
  `schema_version: 3` ([keyword search](keyword-search.md)). Other output keeps
  version 2. Without it they still raise `SigmaFeatureNotSupportedByBackendError`,
  but the message changed: update allowlists that match the old
  "Value-only string expressions..." text.
- IPv6 CIDR values follow pySigma 2's narrower expansion (19 SigmaHQ rules
  change), and a CIDR expanding to several patterns inside an AND is now
  parenthesized; before, it could match events failing the rest of the AND.
- A `value_count` over a list of fields raises
  `SigmaFeatureNotSupportedByBackendError` instead of a `TypeError`.

## From 2.1.1 to 2.2.0

Regenerate queries and rulesets from their Sigma sources. Version 2.2.0 includes
the unpublished 2.1.2 changes and requires pySigma 2.1.0 through the latest 2.x.

- Global filters with identifiers such as `_skip` now apply correctly.
- Numeric comparison modifiers reject malformed and nonfinite input, and compare
  numeric text by value. For example, a TEXT field holding `'2'` fails `gt: 10`.
- Channel and EventID metadata use the shortest proven allow-list for an AND.
  This preserves values SQLite may equate through case folding or numeric affinity.
- Each detection entry declares only the fields and keyword text its condition
  reads. Correlations collect prerequisites across their referenced predicates.
- CIDR expansion remains the default. Exact IPv4 `/32` predicates use built-in
  SQL. Other exact CIDRs require schema and plan version 4 and declare their
  SQL function. Consumers must register it before execution and continue to
  validate any keyword text prerequisites.
  [CIDR examples and registration](../README.md#cidr-matching)

The bundled pySigma 2.0.3 changes also affect existing portable output.

- IPv6 CIDR values also match the uncompressed form Sysmon writes, such as
  `0:0:0:0:0:0:0:1` for `::1`; a filter like `not DestinationIp|cidr: ::1/128` no
  longer lets that spelling through. All 20 SigmaHQ rules with IPv6 CIDR values change.
- Rule metadata loses control characters, line breaks included, so a multi-line
  `description` becomes one line with nothing where each break was.

## Sigma 2.1 conformance changes

Regenerate an existing rule containing `stamp|week: 1` to pick up ISO week
numbering. It now includes 1 January 2025. Select `week_mode="legacy"` to
reproduce older SQL that assigns that date to week 0. Regenerated `windash`
and bounded regex predicates can also change matches. For example,
`message|re|startswith: ab` matches `ab123` and excludes `xxab123`. Select
`modifier_mode="pysigma"` to reproduce the older `windash` and regex SQL.

Structured callbacks may keep or drop individual queries. A callback that
substitutes SQL should request plain output. Derived structured entries need
the compiler's source fields and matching execution plan.

In plain output, a parent correlation now reads the rows of a referenced
correlation whose SQL a callback replaced. Earlier releases recompiled the
child and ignored the replacement. The parent reads `alert_id`,
`occurrence_time`, `metric_value`, `event_ids` and, for grouped rules,
`group_keys`. A replacement that drops or renames one of those columns makes
the parent query fail when SQLite prepares it.

With default options, existing consumers receive schema versions 2–4.
Enabling Unicode matching, per-row presence, or exact aggregation can produce
schema 5. Upgrade the executor before distributing those entries. Existing
flattened event stores need a new presence column populated from their source
records before they can distinguish missing and explicitly null fields.
[Consumer contract](output-format.md) · [Support and examples](sigma-conformance.md)

## From 2.2.0 to 2.3.0

Version 2.3.0 changes no default. Regenerated output stays the same unless you
opt into the new presence representation. It requires pySigma 2.1.2 through the
latest 2.x: pySigma 2.1.1 and 2.1.2 fix Jinja sandbox escapes in template
transformations and a ReDoS in `sigma.matching`.

- `presence_representation="null-field-names-v1"`, set on the backend or as
  processing-pipeline state, makes `presence_field` list only the fields a
  source event carried as null. A non-NULL column or a listed name satisfies
  `exists: true`, and listed names match ASCII case-insensitively. Entries
  using it stay at schema and plan version 5 and name the representation in
  `presence`. A 2.2.0 executor rejects them, so upgrade the executor before
  distributing them. [Capturing source presence](output-format.md#capturing-source-presence)

## After 2.3.0 (unreleased)

- Upgrade pySigma to `>=2.4.0,<3` before installing the backend. Development
  uses 2.5.0. Keep pipeline versions fixed when comparing generated rulesets.
- Python 3.15 is supported (`strict.py` parses and formats wide integers in
  chunks without relying on `Decimal` bypassing Python's digit cap).
- Both output formats honor the pipeline's `max_correlation_query_length`
  setting. The default is 10,000,000 characters across the referenced queries.
  A correlation exceeding that limit now fails conversion. Review the
  referenced rules and the [pySigma policy changes](https://github.com/SigmaHQ/pySigma/releases/tag/v2.4.0)
  when investigating a new rejection.
- With `collect_errors=True`, dependent correlations retain the originating
  failure on pySigma 2.4.1 and later.
- `|fieldref` with `startswith`, `endswith`, or `contains` now emits
  `substr()`/`instr()` on `lower()` of both fields instead of `LIKE` with
  escaped `REPLACE(...)`, avoiding SQLite's 50,000-byte `LIKE` pattern-length
  abort on long event values. Existing saved rulesets with those rules will
  show updated SQL when regenerated (for example, Hayabusa `|fieldref|endswith`
  rules in `Zircolite-Rules-v2`).
- With `collate_nocase=True`, boolean comparisons also apply `COLLATE NOCASE`
  to their text branch (`Flag='true' COLLATE NOCASE OR Flag=1`). Default output
  (`collate_nocase=False`) is unchanged.
- Field names `true` and `false` (any case) are backtick-quoted so they always
  refer to columns rather than evaluating as SQLite boolean constants `1`/`0`
  when absent.
- Schema versions stay unchanged for all existing defaults.

### Reproducing the Zircolite-Rules-v2 release

The [Rules v2 snapshot](https://github.com/wagga40/Zircolite-Rules-v2/tree/38c4e8a664df4feef1da1547acaaadd218454d2b)
uses backend 2.3.0, pySigma 2.1.2, and Windows and Sysmon pipelines 3.0.0.
With backend 2.3.0, those pipelines, and the same 15 source revisions, pySigma
2.4.0 reproduces the published rules unchanged. With the unreleased backend,
expect updated SQL only on rules that use `|fieldref` with `startswith`,
`endswith`, or `contains` (such as Hayabusa's `|fieldref|endswith` rules).
pySigma 2.5.0 adds two detections because its shared Windows mapping recognizes
`smbclient-connectivity` and `smbserver-connectivity`. The two additions also
occur with the released backend 2.3.0. Review them separately before publishing.

For a release comparison, use isolated environments for the locked control and
the candidate wheel. In each, run the [Rules v2 maintenance checks](https://github.com/wagga40/Zircolite-Rules-v2/blob/main/docs/maintenance.md)
at the same `release-manifest.json` revisions. Compare the audit exclusions and
run `ruleset_diff.py` on the two regenerated directories, including experimental
correlations. Repeat with the released backend on the candidate pySigma version
to isolate changes in rule eligibility from changes in SQL generation.
