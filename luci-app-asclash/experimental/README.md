# Grouped AND Ucode prototype

This is an isolated experiment; the package does not install it and
`clash-rules` does not call it. The production firewall path is unchanged.

`grouped-and.uc` has three pure stages. Its version 1 JSON contract is exercised
by `tests/fixtures/grouped-and-ucode.json`; the shell comparison snapshot is in
`tests/fixtures/grouped-and-shell-baseline.json`.

## JSON contract, version 1

The fixture wraps the input payload with `contract_version: 1` for test-vector
versioning. The JSON payload passed to Ucode is one object with these fields:

- `rules`: an array of strings decoded from Mihomo's top-level YAML `rules:`
  list. Each item is the rule text without the YAML list marker.
- `provider_cidrs`: an object mapping rule-provider names to already-read CIDR
  arrays. The shell owns provider file access, parsing and persistent cache;
  Ucode receives data only and performs no filesystem I/O.
- `auto_cidrs`: the validated CIDRs from the generated unconditional AUTO
  whitelist block.
- Optional `nested_provider_rules`: an object mapping classical provider names
  to arrays of decoded payload strings. The experimental nested parser accepts
  AND rules containing only IP-CIDR operands, optional NETWORK and one DST-PORT;
  the payload rule has no terminal action. Its `nested_resolver` result is
  separate from top-level groups to preserve the shell's separate group keys.
  Loading provider files and selecting providers remain shell responsibilities.
- `nft`: a normalized renderer input with `tcp_mark` and `udp_mark` (unsigned
  decimal marks or hexadecimal strings), `sets`, and `groups`.
- Each set has a stable `key` shaped as `set_` plus 32 hexadecimal characters
  and a non-empty `cidrs` array of IPv4 CIDR strings or bare IPv4 addresses
  (treated as `/32`). Duplicate CIDRs are removed while preserving first-seen
  order.
- Each group has a set `key`, `network` (`tcp`, `udp`, or `*`), a validated
  `ports` string (comma-separated ports or inclusive ranges), and `action`
  (`proxy` or `reject`).

The output object has `parser`, `resolver`, and `generator` members.
`parser.records` holds accepted rules as ordered `operands`, `network`, `ports`,
and original `action`; `parser.diagnostics` reports accepted count and
skip-reason counts ordered by the first occurrence of each reason, with one
sample per reason. Reasons include
`malformed-rule-or-missing-action`, `missing-action`, `excluded-action-*`,
`unsupported-condition-*`, `no-supported-ip-cidr-operand`,
`unsupported-or-multiple-network`, `missing-or-multiple-dst-port`,
`empty-dst-port`, and `invalid-dst-port`.

`resolver.groups` contains the resolved CIDR lists by network/port condition,
with normalized `proxy` action and source labels. Provider values are validated,
deduplicated, and invalid entries are ignored like the current shell filter.
Multiple operands are intersected as IPv4 ranges and emitted as aligned CIDRs;
missing providers, empty providers, invalid inline CIDRs, empty intersections,
and AUTO-covered results are counted in `resolver.diagnostics`. AUTO filtering
uses exact CIDR-string matches, matching the existing shell path; it does not
subtract a contained subnet geometrically. Provider file parsing/cache,
content-based set IDs, mode/mark selection, and nft application remain outside
Ucode. Resolver skip reasons are `invalid-parser-record`, `missing-provider`,
`invalid-provider-data`, `empty-provider`, `invalid-inline-cidr`,
`empty-intersection`, `covered-by-auto`, and `unsupported-operand`; input-shape
errors are `invalid-parser-records`, `invalid-provider-cidrs`,
`invalid-auto-cidrs`, and `invalid-auto-cidr`.

Nested parser strictness follows the prototype's top-level validation and can
reject malformed or unsupported lines that the legacy shell parser accepts.
Only explicitly supplied, already decoded payload lines are input; selecting
active providers and interpreting YAML quoting/comments are external work.

`generator.lines` is the ordered nft command list, `generator.batch` is those
lines joined with a final newline, and `generator.error` is null on success or
a stable error code. Current errors are `invalid-nft-input`, `invalid-mark`,
`invalid-set`, `invalid-cidr-in-<key>`, `empty-set-<key>`, `set-name-collision`,
`duplicate-set-content-mismatch-<key>`, `group-references-unknown-set`,
`invalid-network`, `invalid-ports`, and `invalid-action`. Generator errors
return no partial lines or batch. Set names use the first 12 hex characters of
the set key, so collisions between different keys are rejected.

For parser records, `RULE-SET` operands are listed before inline `IP-CIDR`
operands, preserving order within each matcher type. An omitted NETWORK becomes
`*`; parsing does not resolve providers or normalize actions. The renderer gets
already resolved CIDR sets, maps proxy/reject to marks/reject statements, and
uses 500 elements as the maximum size of one `add element` line.

## Baseline comparison

The shell fixture is a frozen snapshot from the 4.8.5.11 parser. The test
extracts the production `extract_grouped_port_rules()` AWK body and checks that
its live output still matches this snapshot, then compares the shared supported
subset with Ucode. It also locks in known intentional strictness differences:
shell currently overlooks unsupported matchers and can mistake
`SRC-IP-CIDR` for `IP-CIDR`; Ucode rejects those inputs. Changes to either
behavior must update the classification and expected records deliberately.
Renderer golden assertions independently lock the exact nft batch output.

`grouped-and.uc` has three pure stages:

1. Parse YAML-decoded strings from Mihomo's top-level `rules:` array into
   structured records. Only `IP-CIDR` / `RULE-SET` sources plus one optional
   `NETWORK` and exactly one valid `DST-PORT` are accepted. Unsupported
   matchers such as `DOMAIN`, `SRC-IP-CIDR`, and process rules are reported and
   skipped, following the ASClash policy.
2. Resolve provider and inline CIDR operands from shell-supplied arrays, compute
   range intersections, deduplicate entries and filter exact AUTO matches.
   Provider loading/parsing/cache and file I/O remain external.
3. Render an nft batch from already-resolved CIDR sets and normalized
   `proxy`/`reject` conditions. Content-based set IDs, mode/mark selection,
   `nft -c`, apply, and rollback remain external.

## Shadow batch comparator

`grouped-and-snapshot.sh` copies explicitly listed files to a new private
directory. Its manifest is `safe-name|absolute-source-path`, one file per
line. It checks source hashes while copying and again before publishing,
checks the manifest and operation lock before and after the copy, and limits
the snapshot to 128 files and 16 MiB. The caller chooses the inputs and should
exclude secrets. For example, the shell batch, metadata and referenced CIDR
sets can be copied and passed to `grouped-and-shadow-artifacts.sh`.

This is an optimistic check, not a lock: a writer can start and finish between
the checks or a file can change and revert. Successful copying therefore does
not prove an atomic, single-generation snapshot. Do not use it to authorize
runtime changes. It never acquires or deletes the service operation lock.

`grouped-and-verify-snapshot.sh` checks a copied set of production artifacts:
the source and applied digests must agree, the batch checksum must match, and
each referenced CIDR file must match the MD5 in its set key. Unreferenced set
files cause failure. The snapshot must name its files `metadata`, `batch`,
`digest`, `applied-digest`, `batch-checksum`, and preserve the shell CIDR set
filenames. These checks detect inconsistent artifacts but do not establish
that the source config and provider inputs are from the same generation.

`grouped-and-pipeline.sh` takes such a verified snapshot, an `input.json` made
by the caller, and explicit TCP/UDP marks. It runs Ucode parser and resolvers,
constructs content-keyed sets using shell MD5, and compares the rendered batch
with the snapshot. It returns 0 on match, 1 on mismatch, and 2 on input or
processing errors. It creates temporary files and never calls `nft`.

When invoked directly, the pipeline does not prove where `input.json` came
from. Use the one-command helper below for experimental live collection.
The helper enforces a 64 MiB per-process virtual-memory limit, rejects input
JSON over 16 MiB, and terminates the resolver after 30 seconds. Other stages
do not have a time limit. Do not hook it into runtime on the strength of a
matching batch alone.

`grouped-and-generation-digest.sh` independently recomputes the production
`generator=6` source digest from the selected config, whitelist and provider
files, without copying the complete config. It extracts the installed shell's
parser functions and supports only the documented generator version. The
digest algorithm is mirrored here and must be reviewed if production changes.
`grouped-and-collect-input.sh` creates the Ucode input from selected top-level
AND rules, the AUTO block, normalized provider caches and nested classical
rules. It fails on missing source files or caches, unsupported provider names or
YAML shapes, and verifies provider cache copies. For each top-level provider,
`grouped-and-verify-provider-cache.sh` derives the production v1 parsed-cache
key from the current raw source, normalizes that entry using the production
filter and compares it with the copied CIDRs. It also reparses the provider
text with the production parser and compares the result. For MRS, it requires
the existing content-keyed converted text and reparses that text. Missing cache
entries cause failure. The generation guard runs the collector itself, compares
the digest before and after, and buffers pipeline output until the final check.

`grouped-and-run-shadow.sh` is the experimental one-command entry point. It
reads the current marks and settings, captures and verifies shell artifacts,
checks the batch generation digest, and runs the guarded pipeline. Set
`UCODE_BIN` and `UCODE_MODULE` to the experimental interpreter and module.
It returns 0 on match, 1 on mismatch, and 2 on failure. It does not install
itself or run automatically.

These helpers check the operation lock but do not acquire it: a change that
occurs and reverts between checks can remain undetected. Source digest checks
rely on the integrity of the MRS conversion cache: its filename alone does not
prove that the cached text was produced from the current MRS bytes.
Differences in YAML decoding or strict parser semantics can
require investigation. Do not treat the result as an atomic snapshot or as
authorization to switch runtime.

`grouped-and-short-lock.sh` is a prototype for a short read-only capture and
is tested only against a disposable lock. It uses an ownership marker, refuses
an existing lock, and attempts to terminate long captures. A separate watchdog
attempts to remove its own marker and empty lock directory after the holder
dies; isolated tests cover holder `SIGKILL` and replacement of the directory by
another owner. Its deadline and crash recovery are best-effort: holder death
before watchdog startup, watchdog death, PID reuse, and blocked I/O remain
unresolved. The service uses the same directory lock for start/stop/update, so
this helper must not be used with the production lock until those cases and
recovery are addressed.
Mihomo can also update provider files without taking the ASClash operation
lock; provider/source checks are still required even with a lock.

`grouped-and-capture-under-lock.sh` is a separate prototype that captures
artifact files and selected inputs under a disposable test lock, leaving an
explicitly pending evidence directory. The expensive provider reparse is
deferred: run `grouped-and-verify-evidence.sh` only after the lock is released,
then feed the verified `input.json` to the offline pipeline. The input and
provider manifest are checksummed, and current source generation and each
provider are checked during verification. These stages are not wired into the
one-command helper or the production lock. A capture interrupted by the
watchdog must be treated as failed even if some temporary files exist.

The generation capture fixture in `tests/test-grouped-generation-capture.sh`
instruments a private copy of the production generator functions. It captures
canonical shell rules, the AUTO list, provider operands at their point of use,
and the classical payload bytes used by the nested parser. It publishes the
capture directory after dry-run batch generation and a final check of provider
source hashes. The fixture uses `flock` on a persistent file in its private
test directory. The test rejects concurrent invocations, catches a provider
change before publication, and checks TERM cleanup. It kills the fixture with
SIGKILL on both sides of the rename, then verifies that the next invocation
reclaims an abandoned staging directory or preserves the published snapshot.
With `UCODE_BIN` set, it also compares the batch after releasing the fixture
lock. The fixture supplies its own decoded top-level rule.

For a controlled diagnostic invocation of `clash-rules`, set
`ASCLASH_CAPTURE_GROUPED_RENDERER=true` in its environment. After successful
grouped nft submission and writing the grouped digest, a process holding the
service operation lock can publish a private
`/tmp/clash/grouped-shadow.*` directory. It contains the exact shell batch,
renderer metadata and CIDR sets, the grouped digest, and the TCP and UDP marks
on successive lines of `marks`. This captures one grouped step, which can
still be rolled back by a failure later in the enclosing firewall operation.
Run `grouped-and-shadow-artifacts.sh` against this directory separately and
remove the snapshot after comparison. Capture failures are logged and leave
the grouped apply result intact. Use this flag for individual diagnostic runs.

For an individual `clash-rules` invocation, `ASCLASH_GROUPED_UCODE_RENDERER=true`
enables guarded candidate selection under the existing service operation lock.
The shell produces the reference batch. An optional system `ucode` renders a
second batch from the same grouped artifacts. Each child stage has a 5-second
deadline and resource limits. If the candidate matches the reference byte for
byte, the normal nft submission uses it. Missing tools, export/render errors
and differences use the shell batch. The shell still owns cache publication
and rollback. An nft failure is returned to the existing rollback path after
one submission.

`ASCLASH_CAPTURE_GROUPED_SOURCES=true` on the same invocation additionally
forces grouped generation and batch rendering under the service operation lock.
After a successful firewall and policy-routing setup, the snapshot can contain
`sources/rules` (canonical shell rows), `sources/auto`, the normalized provider
operands, and a manifest of those operands. The source digest must match the
applied grouped digest. Snapshots with known missing inputs are suppressed.
The rows are evidence of what the shell generator consumed.
New snapshots include `sources/parser-rules`, the exact AND strings passed
to the shell rule parser after extracting YAML list items and stripping
comments. They also contain the private byte copies of classical text
providers that the shell used for nested parsing. The full YAML document
and binary MRS inputs are outside this snapshot.
Pass the published directory to `grouped-and-replay-sources.sh` with
`UCODE_BIN` and `UCODE_MODULE` set. It reconstructs equivalent AND strings
from the canonical rows, feeds the captured operands to the bounded Ucode
pipeline, and compares its batch with the shell batch in the snapshot.
Use `--parser-inputs SNAPSHOT` to start from the captured AND strings and
classical payloads. Top-level provider CIDRs in that mode still come from
the normalized operand files.

To verify an existing `ipcidr` MRS conversion independently, run
`sh tests/test-grouped-mrs-conversion.sh /path/to/mihomo provider.mrs cached.txt`
on a Linux host with GNU time and timeout. The test uses a private working
directory, bounds process address space, file size and execution time, reports
peak RSS, and compares the converted text byte for byte.

`grouped-and-export.sh` converts the shell's already-normalized grouped
metadata (`key|network|ports|action`) and content-keyed CIDR files into the
renderer portion of the Ucode JSON contract. TCP/UDP marks are explicit
arguments so MIXED-mode UDP mark selection stays with the shell caller. It
validates metadata characters before emitting JSON and writes no partial
document on invalid input. It does not parse rules, open provider files, read
AUTO whitelist data, or calculate content hashes; those remain shell-owned.

`grouped-and-shadow-artifacts.sh` composes that exporter with the comparator
for a router-side read-only check. It accepts the shell metadata file, the
directory holding its content-keyed CIDR files, the marks selected by the
current shell mode, and the shell candidate batch. For the current runtime
artifact names, these are normally `/tmp/clash/fakeip_port_groups`,
`/tmp/clash`, and `/tmp/clash/fakeip_port_groups.nft`; use marks from the same
generation cycle. Example after copying the experimental files to the router:

```sh
UCODE_BIN=/usr/bin/ucode \
UCODE_MODULE=/tmp/grouped-and.uc \
  sh /tmp/grouped-and-shadow-artifacts.sh \
  /tmp/clash/fakeip_port_groups /tmp/clash 0x80 0x81 \
  /tmp/clash/fakeip_port_groups.nft
```

The marks above are illustrative; pass the values selected by the active
TPROXY/TUN/MIXED configuration. This command only reads the supplied shell
artifacts and compares output. It never invokes `nft` or changes runtime
state. Exit `0` means byte-identical batches, `1` means mismatch, `2` means
export/render failure, and `64` means incorrect invocation.

`grouped-and-shadow.sh` is a manually invoked experiment, not wired into
`clash-rules` and not installed by the package. It accepts the v1 contract
payload (the `input` object inside the versioned test fixture) and a
shell-generated candidate batch, asks Ucode to render its candidate into a
temporary directory, and compares the two files byte-for-byte. It never calls
`nft`, writes firewall state, or reads provider/AUTO files. This helper accepts
normalized JSON; use `grouped-and-shadow-artifacts.sh` to export production-
shaped metadata/CIDR files first.

Example:

```sh
UCODE_BIN=/usr/bin/ucode \
UCODE_MODULE=/opt/asclash/experimental/grouped-and.uc \
  /opt/asclash/experimental/grouped-and-shadow.sh input.json shell-candidate.nft
```

The batch comparator exits `0` for identical batches, `1` for a content
mismatch, `2` for Ucode/render failure, and `64` for incorrect invocation. The
exporter exits `2` for invalid artifacts and emits no partial JSON. The helper
prints a unified diff on mismatch when `diff` is available. The Node harness
exercises artifact export, exact comparison, mismatch, renderer failure,
unsafe metadata, and the combined router-side adapter using temporary files
and checked-in shell-shaped fixtures.

The resolver differential also extracts and runs the current production
`extract_ipv4_cidr_from_rule_provider_file()`,
`filter_valid_provider_entries()`, and `intersect_ipv4_cidr_files()` functions.
Raw `classical` YAML and `ipcidr` list fixtures are parsed by the production
shell functions, then the same normalized arrays are passed to both Ucode and
the shell resolver helpers. AUTO exact-match filtering is included. A
regression vector intersects two disjoint `/25` results with a broader inline
`/16`; the shell helper now keeps both results, matching Ucode. The test
requires zero resolver deltas.

The integration harness also extracts production
`generate_grouped_port_sources_impl()` and
`apply_grouped_port_nft_rules_impl()` into a temporary directory, remaps their
`/tmp/clash` artifacts there, and supplies the same raw provider files and
shared shell parser records. Its `nft` mock accepts only the validation call;
an apply call fails the test. In dry-run mode, the resulting shell batch must
byte-match the Ucode renderer output. A separate Ucode resolver candidate is
compared semantically and byte-for-byte against the production shell batch.

This comparison covers the normalized set/rule renderer stage. It does not
yet run shell rule parsing/provider resolution and Ucode resolution over the
same live configuration; those need a separate differential stage before a
runtime shadow hook is considered.

The `4.8.5.11` release baseline predates strict rejection of unsupported
matchers in the shell parser. That intentional behavior difference is confined
to this prototype; do not wire it into runtime until its output is compared
against representative configs and OpenWrt Ucode versions are tested.

Run `tests/test-grouped-and-ucode.js` with `UCODE_BIN` pointing to a native
interpreter, or `UCODE_WSL_BIN` pointing to an interpreter accessible inside
WSL. The test checks strict compilation, parser and resolver goldens, shell
baseline comparisons, rendered marks/actions, injection rejection, and
500-element batch chunking.
