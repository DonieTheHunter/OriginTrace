# Archive extractions

This folder is reserved for future implementation. It currently performs **no
detection** and is not called by `main.py`.

Possible future evidence: archive member metadata, content hashes and filesystem timelines.
Use shared image and NTFS helpers from `core/` when implementing these collectors.
Keep origin-specific collection and correlation functions in this folder.
Do not interpret an unimplemented detector as "no evidence found".
