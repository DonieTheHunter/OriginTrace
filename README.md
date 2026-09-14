# File-origin tool — modular version

This is the existing v3 USB investigation code split into smaller files.
It remains function-based, and the explanatory comments are preserved.
USB behavior, command-line options, and the JSON report structure are unchanged.

## Folder layout

```text
file_origin_tool/
├── main.py                     # Starts and coordinates the investigation
├── reporting.py                # Overall report; calls the USB report functions
├── requirements.txt
├── core/                       # Shared readers for any future origin detector
│   ├── constants.py
│   ├── utils.py
│   ├── image_reader.py         # Read-only image access and partition discovery
│   ├── mft.py                  # File metadata, names and reconstructed paths
│   └── usn.py                  # Change events and rename pairing
├── usb/                        # Implemented USB-origin functionality
│   ├── registry.py             # USBSTOR, MountedDevices, user MountPoints2
│   ├── shortcuts.py            # Match shortcut targets to file history
│   ├── correlation.py          # Device/volume joins and timing context
│   └── reporting.py            # Display USB-specific evidence
├── network_downloads/          # Reserved; not implemented
├── archive_extractions/        # Reserved; not implemented
└── tests/
    └── test_engine.py          # The 27 existing automated tests, ported to modules
```

The MFT and USN readers live in `core/` because their metadata and rename history
will also be useful for downloads and archive extractions. All USB-specific
collection, matching and display code lives in `usb/`.

The two new origin folders contain explanatory READMEs and package markers.
They do not scan for network downloads or archive extractions yet. Their absence
of results must never be interpreted as evidence against those origins.

## Run

Extract the **whole folder**, keeping the files together. Open a terminal inside
`file_origin_tool`, then run:

```powershell
python -m pip install -r requirements.txt
python main.py "C:\Users\donnl\Documents\FORENSIC.dd" "TEST.txt" --json "TEST_report.json"
```

For the exact image path:

```powershell
python main.py "C:\Users\donnl\Documents\FORENSIC.dd" "/Users/Sam/Downloads/TEST.txt" --json "TEST_exact_report.json"
```

Use a new report filename each time. The program refuses to overwrite an existing
report or use the evidence-image path as the report destination.

Other existing options still work:

```powershell
python main.py "C:\Users\donnl\Documents\FORENSIC.dd" --list-partitions
python main.py "C:\Users\donnl\Documents\FORENSIC.dd" "TEST.txt" --offset 227540992
python main.py "C:\Users\donnl\Documents\FORENSIC.dd" "TEST.txt" --usn-max-mb 64
```

Offsets are **bytes** and image-specific. A journal size limit excludes older
data and is flagged in the report. Raw/dd images are supported; convert VMDK first.

## Tests

From this folder, after installing the requirements:

```powershell
python -m unittest discover -s tests -v
```

These are parser and behavior fixtures, including a binary shortcut parsed with
LnkParse3. They are not 27 independent forensic cases or a measurement of
USB-origin accuracy. The mocks now patch the specific module that owns the
function, so the tests exercise the split code rather than the old single script.

## Adding the other detectors later

Keep origin-specific collectors and correlation in the appropriate origin folder.
Reuse `core.image_reader`, `core.mft`, and `core.usn` rather than copying them.
Add the detector to `main.py` only after it works and has tests. Shared readers
do not import origin folders; this avoids circular imports.

## Evidence limits

This is an organizational refactor, not an expanded forensic capability. The
existing limitations remain: MFT extension records are not merged; overwritten
USN history is unavailable; some shortcuts lack supported target paths; registry
transaction logs, Jump Lists and event logs are not parsed. Filesystem volume
serials are not USB hardware serials, and snapshot drive-letter mappings may not
represent historical assignments. A shortcut/device association is a candidate,
not proof of a copy.
