# Network/browser downloads and file-to-file lineage

Implemented collectors, called by `main.py` for every target candidate:

- `zone_identifier.py`: reads the `Zone.Identifier` ADS (ZoneId, HostUrl, ReferrerUrl).
  A missing stream is `absent` - not evidence against a download.
- `browser_history.py`: finds Edge/Chrome `History` per profile, copies it with its
  `-wal`/`-journal` (hashing each copy), reads `downloads` + `downloads_url_chains`.
- `correlation.py`: `assess_download_origin()` labels the acquisition from browser DB,
  Zone.Identifier, Sysmon EID 11/15 and the USN `.crdownload`->final rename.

File-to-file lineage lives in `../provenance.py`:

- `build_lineage()` starts from the selected file and walks back one creator process per
  hop: EID 11 `TargetFilename` -> `ProcessGuid` -> EID 1 `Image` (the creator executable),
  which becomes the next target, until an acquisition link, a missing creator, a loop,
  or the depth limit. USN `FILE_CREATE` vs overwrite decides whether a write is a true
  creation. This is how the tool shows that one file came from another.

Sysmon events are passed in as dicts using Sysmon field names. `main.py` passes an
empty list at the `TODO`; connect your EVTX parser there and the lineage fills in.

## Sysmon EVTX (now wired)

`core/evtx.py` copies the Sysmon Operational log out of the image read-only
(`/Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx`) and
parses EID 1/11/15 into the dicts the correlation and lineage code consume. `main.py`
calls it automatically. Options:

  --sysmon-evtx PATH   use an externally extracted .evtx instead of the in-image log
  --skip-sysmon        ignore Sysmon; use disk artifacts only

Needs `python-evtx` (in requirements.txt). Without it, lineage for a *created* file
(e.g. a dropped DLL) stays indeterminate, because only Sysmon links a file to the
process that wrote it.
