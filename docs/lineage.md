# Secret lineage

## Purpose

The `redline-lineage` crate connects metadata-only findings from `redline-detection`
to the taint and provenance registry in `redline-core`. It also provides graph queries
for inspecting the observable ancestors and descendants of a tracked item.

It does not inspect files, read repositories, monitor processes, or observe agent activity
by itself. A caller must provide a detection report and explicit source trust.

## Observation identity

A detected secret is assigned a stable taint identity based on the detector's keyed
fingerprint. The first observation creates a source record. A later observation of the
same fingerprint at a different location creates a child occurrence connected by a
`COPY` provenance edge.

Occurrence identifiers are deterministic for the combination of fingerprint, source,
byte range, and detector rule. Re-scanning the same location is idempotent within the
same registry. A changed file location or byte range may create a new occurrence.

Fingerprint correlation only works when scans use the same locally managed key. Different
keys intentionally produce different identities. Fingerprints are not proof that a
credential is active or valid.

## Metadata model

Each record contains metadata only:

- Taint ID derived from a keyed fingerprint or an occurrence identifier.
- `SECRET` classification.
- Explicit source trust supplied by the caller for the first observation.
- Source location with line and column.
- Agent identity and observation timestamp.
- Detector rule, secret category, and catalogue version labels.

The original secret value and surrounding source excerpt are never passed to the lineage
crate or written into the provenance graph.

## Querying lineage

`trace_lineage(snapshot, target)` validates the snapshot, then returns:

- The anchor record.
- All known ancestors that can reach the anchor.
- All known descendants reachable from the anchor.
- Provenance edges connecting the returned records.

Records are ordered by creation timestamp and stable ID. This is a metadata graph, not
a reconstruction of arbitrary runtime data flow.

## Rust usage

```rust
use redline_core::{TaintRegistry, Trust};
use redline_lineage::{ingest_detection_report, trace_lineage};

// A DetectionReport is produced by redline-detection.
let mut registry = TaintRegistry::default();
let observations = ingest_detection_report(
    &mut registry,
    &report,
    Trust::Untrusted, // Explicitly chosen by the integration.
    "my-agent",
    1_765_000_000_000,
)?;

let snapshot = registry.snapshot();
let trace = trace_lineage(&snapshot, &observations[0].taint_id)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Limitations and safety boundaries

- This crate correlates detector findings; it does not prove semantic equality beyond
  the keyed fingerprint match.
- It only knows about observations explicitly supplied by an integration.
- It cannot infer copies, transformations, or transfers that were not observed.
- A `COPY` edge here means the same keyed fingerprint was observed at another location;
  it does not claim to have intercepted or watched the copy operation.
- Unknown or partial transformations must remain uncertain; callers must not invent
  lineage edges to make a graph appear complete.
- Persistence remains the responsibility of the existing storage adapter.
