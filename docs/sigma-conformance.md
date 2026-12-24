# Sigma 2.1 support in the SQLite backend

The Python backend and the sqlite target in sigma-cli require pySigma
`>=2.4.0,<3`. Both receive parsed rules. Correlation SQL and the reference
executor require SQLite 3.38 or later with JSON functions. [Sigma specification](https://github.com/SigmaHQ/sigma-specification/releases/tag/v2.1.0)

| Rule or input | Setting and runtime | Behavior |
|---|---|---|
| `message: CAFÉ` | Portable, BINARY columns | Literal equality is case-sensitive. Built-in LIKE folds ASCII for wildcard queries. |
| `message: Cafe` | Portable, NOCASE columns or `collate_nocase=True` | ASCII case-insensitive equality. Compatible indexes can serve literal lookups. |
| `message: CAFÉ`, `message: Stra?e` | `text_mode=unicode`, schema 5 helpers | Full Unicode case folding. A single wildcard consumes one source code point. Case folding does not normalize combining sequences. Field references, keywords, group keys and tuple counts use the selected semantics. |
| `message\|cased` and `message\|re\|i` | SQLite GLOB and a search-style REGEXP respectively | Cased text stays case-sensitive. Regex flags remain explicit. `re\|startswith` and `re\|endswith` anchor the whole alternation to the field boundary, including with multiline mode. `modifier_mode=pysigma` keeps pySigma's unanchored form. |
| `message\|windash: —a-b` | Portable SQL, partial support | Up to three dash positions each match all five Windows dash spellings. Longer values expand only word-start dashes, with at most three of those allowed by pySigma. Full permutations beyond this limit need a bounded matching strategy. `modifier_mode=pysigma` always uses word-start dashes. |
| `image\|utf16le\|base64: ab` | pySigma modifier chain | Both `utf16le` and its alias `wide` match `YQBiAA==`. `utf16be` and `utf16` also require a text-compatible final encoding for binary values containing NUL. |
| `stamp\|week: 1` | ISO by default, or `week_mode=legacy` | ISO uses weeks 1–53. Week 53 extends the published 1–52 range. Week 0 matches no ISO date. Legacy %W counts days before the first Monday as week 0. |
| `User\|exists: true` | `presence_field=_present`, schema 5 | Absent, explicitly null and empty values remain distinguishable. Populate the JSON array with mapped field names at ingestion. With `presence_representation=null-field-names-v1`, the array lists only fields stored as NULL; a non-NULL column or a listed name, compared ASCII case-insensitively, satisfies `exists: true`. With the default flattened schema, SQL NULL represents absence. |
| `ip\|cidr: 2001:db8::/32` | `cidr_mode=exact` | Address-family-aware membership. Register CIDR for exact networks except IPv4 /32. Default expanded mode checks text spellings. |
| `condition: {field: [User, Host], gte: 3}` on `value_count` | Portable SQLite | Counts distinct complete value tuples. A missing component excludes the tuple. Reference-specific aliases apply to each field. |
| Partial `temporal_ordered` thresholds | Portable SQLite | Ordered slots require strictly increasing times in the same window and group. The metric counts distinct slots observed and evidence retains qualifying ordered sequences. |
| `condition: {field: Bytes, gt: 1000}` on `value_sum` | Portable or `sum_mode=exact` | Portable SQL preserves integer sums when it can establish a safe range. Exact mode uses a widened accumulator. Integral totals beyond SQLite INTEGER range are decimal text. Fractional windows yield REAL. |
| `value_percentile` | Numeric field and explicit percentile | For a 95th percentile, use `condition: {field: Duration, percentile: 95, gt: 100}`. The categorical example without a percentile has no supported statistical interpretation. |

Modifier adaptations run before user processing pipelines and use the original
value and modifier sequence retained by pySigma. A later transformation that
replaces a value supplies the new matching expression. An already-transformed
detection item whose original value was discarded cannot be reconstructed.

## Consumer requirements

Zircolite 4.11 reads rulesets and correlation plans through schema 3.
[Zircolite-Rules-v2](https://github.com/wagga40/Zircolite-Rules-v2) validates
schema 2 for published entries. Keep portable defaults when producing those
files. Keyword search needs schema 3 and a populated full-text column.

Exact CIDR needs schema 4 for networks that call a SQL helper. IPv4 /32
uses ordinary equality. Full Unicode folding, explicit null tracking and
widened integer sums require a schema 5 consumer. Supporting these options in
Zircolite would require validating the [execution requirements](output-format.md)
and registering the declared functions on each connection. Presence tracking
also needs field names captured during ingestion, before flattening loses the
distinction between absent and explicitly null values.

## Inputs affected by pySigma parsing

The [compatibility tests](../tests/test_pysigma_compatibility.py) reproduce
four remaining parser limitations (six parametrized xfail cases) on pySigma
2.4.0 and 2.5.0. Each test proceeds to conversion automatically once the parser
preserves the input.

| Published input | Parser behavior | Working input or dependency change |
|---|---|---|
| Global filter `not 1 of them` or `not all of them` with a private `_helper` | Name qualification makes the private helper visible to the selector. | Use explicit selection names. Preserve the leading underscore when qualifying filter identifiers upstream. |
| Detection threshold `gt: 9007199254740993` | Constructing SigmaNumber rounds this rule literal to 9007199254740992 in pySigma. | Use an equivalent comparison with a representable boundary where possible. Preserve Python integers during type construction upstream. |
| Top-level `generate: true` | The parser drops the flag. Conflicting top-level and nested values cannot be detected after parsing. | Use `correlation.generate: true`. Normalize and validate both flags in pySigma before resolving references. |
| `condition: {gt: 100, lte: 200}` | pySigma rejects multiple comparison operators. | The parser must retain both bounds. The backend must then apply both comparisons to the same metric, group and window. A single bound changes the rule's meaning. |

The [published correlation schema](https://sigmahq.io/sigma-specification/json-schema/sigma-correlation-rules-schema.json)
places `generate` at the top level. Use the nested spelling above with these
pySigma versions. The [correlation specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
describes combined bounds and includes a percentile example without a percentile.
Use an explicit numeric percentile until that example has a defined interpretation.

[Rule conditions](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html#condition) · [Filters](https://sigmahq.io/sigma-specification/specification/sigma-filters-specification.html) · [Modifiers](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html)
