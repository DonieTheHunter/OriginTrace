# Archive extractions (implemented)

`archive.py` recognises a file that was extracted from an archive and links it to
that archive, as a hop in the reverse lineage (`../provenance.py`).

- `extractor_info(image, command_line)`: detects a PowerShell `Expand-Archive`
  process and pulls `-Path`/`-LiteralPath` and `-DestinationPath` (named or positional).
- `verify_member(...)`: finds the archive in the image, copies it out read-only, and
  **hashes the ZIP member** against the extracted file's SHA-256.

The lineage walk, on reaching an extracted file:
1. sees its creator process is an extractor,
2. records an `archive` link — `corroborated` if the member hash matches,
   `directly recorded` if the member is present but unhashed, `inferred` if only a
   name matches, `indeterminate` if the archive is gone,
3. pivots to the **archive**, which the next hop traces to its browser download.

## Content-based matching (method-agnostic)

`build_zip_index()` / `find_source_archive()` hash every member of each `.zip` on the
volume and match an extracted file to its source archive **by content (SHA-256)**,
regardless of the extractor. This is what catches Windows Explorer / 7-Zip / drag-drop
extractions, which leave no `Expand-Archive` command line. The walk tries this before the
command-line hop; the index is built once and cached, scoped with size/count caps, and
downloaded archives (those with a Zone.Identifier) are preferred. Disable with
`--skip-zip-scan`.

Label: `corroborated` when a Sysmon write to the path also exists, else `directly recorded`
on the hash alone. Per the proposal, a **deleted archive is `indeterminate`** (command-line
hop) — the tool never asserts an archive relationship from a matching filename alone.
