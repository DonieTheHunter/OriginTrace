# Refactor validation

- All 27 ported parser/behavior tests passed with Python 3.12 and the versions
  in requirements.txt. Tests exercise the new modules.
- All 35 original functions were retained. 34 function bodies are unchanged;
  print_volume_report delegates its existing USB section to usb/reporting.py.
- The modular program completed an end-to-end read-only run against the supplied
  FORENSIC.dd image, scanning its two readable NTFS volumes.
- The full JSON report matched the previous v3 report exactly after removing
  only generated_utc, the report-generation timestamp.
- Both per-volume console reports matched the old rendering exactly.
- The tests check that application code has no class definitions and that every
  function retains at least two explanatory comments.

These checks establish consistency with v3 on these fixtures and this image;
they are not a measurement of forensic accuracy on arbitrary images. Existing
partial-artifact warnings are preserved. The two reserved origin folders are
not implemented or included in the evidence scan.
