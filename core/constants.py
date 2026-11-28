"""Shared read sizes and NTFS reference bit masks."""

CHUNK = 1024 * 1024

FRN_MASK = (1 << 48) - 1

# Container formats whose members can be extracted into new files.
ARCHIVE_EXTENSIONS = ('.zip', '.7z', '.rar', '.tar', '.tgz', '.tar.gz', '.gz', '.tbz2', '.tar.bz2',
                      '.bz2', '.txz', '.tar.xz', '.xz', '.cab')

# Names browsers give a download before it completes (renamed to the final name afterwards).
# Deliberately excludes the generic '.tmp': many programs (installers, droppers, Office) write
# a '.tmp' and rename it, so a '.tmp'->final rename is not evidence of a browser download.
PARTIAL_SUFFIXES = ('.crdownload', '.part', '.partial', '.download', '.opdownload')
