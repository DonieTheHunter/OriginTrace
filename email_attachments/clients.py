"""Email client process names, attachment-cache folders and webmail URL patterns.

These are the fixed facts the email collectors match against. They are kept in one
place so an analyst can extend them (e.g. a new client build) without touching logic.
"""
from __future__ import annotations

import re
from core.utils import normalize_path

# Process image (lower-case basename) -> email client it belongs to.
EMAIL_CLIENT_IMAGES = {
    'outlook.exe': 'Outlook (classic)',
    'olk.exe': 'Outlook (new)',
    'hxoutlook.exe': 'Windows Mail',
    'hxtsr.exe': 'Windows Mail',
    'thunderbird.exe': 'Thunderbird',
    'wlmail.exe': 'Windows Live Mail',
    'winmail.exe': 'Windows Mail (Vista)',
    'msimn.exe': 'Outlook Express',
}
WEBVIEW_HOST = 'msedgewebview2.exe'

# Folders where a mail client writes an attachment when the user opens or previews it.
# Group 'user' is the profile folder name; the match end is the cache root.
CACHE_PATTERNS = [
    (re.compile(r'^/users/(?P<user>[^/]+)/appdata/local/microsoft/windows/'
                r'(?:inetcache|temporary internet files)/content\.outlook'), 'Outlook (classic)', 'Outlook secure temp folder'),
    (re.compile(r'^/documents and settings/(?P<user>[^/]+)/local settings/temporary internet files/'
                r'(?:content\.outlook|olk[^/]*)'), 'Outlook (classic)', 'Outlook secure temp folder (XP)'),
    (re.compile(r'^/users/(?P<user>[^/]+)/appdata/local/microsoft/olk/attachments'), 'Outlook (new)', 'new Outlook attachment folder'),
    (re.compile(r'^/users/(?P<user>[^/]+)/appdata/local/packages/microsoft\.windowscommunicationsapps_8wekyb3d8bbwe/'
                r'localstate/files/s0/[^/]+/attachments'), 'Windows Mail', 'Windows Mail attachment folder'),
]

# Download URLs that are attachment endpoints of a webmail service (matched case-insensitively).
WEBMAIL_ATTACHMENT_URLS = [
    (re.compile(r'^https?://attachments\.office\.net/'), 'Outlook on the web'),
    (re.compile(r'^https?://(?:[^/]+\.)?(?:outlook\.office365?\.com|outlook\.live\.com|outlook\.office\.com|outlook\.cloud\.microsoft)/'
                r'.*(?:getfileattachment|getattachment|attachment\.ashx|downloadattachment|/attachments?/)'), 'Outlook on the web'),
    (re.compile(r'^https?://[^/]+/owa/.*(?:getfileattachment|attachment\.ashx)'), 'Outlook Web App (on-premises)'),
    (re.compile(r'^https?://mail\.google\.com/mail/.*[?&](?:attid=|view=att)'), 'Gmail'),
    (re.compile(r'^https?://mail-attachment\.googleusercontent\.com/'), 'Gmail'),
    (re.compile(r'^https?://(?:[^/]+\.)?mail\.yahoo\.com/.*(?:/content/parts/|attachment)'), 'Yahoo Mail'),
    (re.compile(r'^blob:https://mail\.proton\.me/'), 'Proton Mail'),
    (re.compile(r'^https?://(?:mail|webmail)\.[^/]+/.*attach'), 'webmail (generic URL pattern)'),
]
# Pages of webmail apps: a download whose referrer/tab is one of these started in webmail,
# but it may be a link inside a message rather than an attachment.
WEBMAIL_PAGES = [
    (re.compile(r'^https?://(?:outlook\.office365?\.com|outlook\.office\.com|outlook\.live\.com|outlook\.cloud\.microsoft)/(?:mail|owa)'),
     'Outlook on the web'),
    (re.compile(r'^https?://mail\.google\.com/mail/'), 'Gmail'),
    (re.compile(r'^https?://(?:[^/]+\.)?mail\.yahoo\.com/'), 'Yahoo Mail'),
    (re.compile(r'^https?://mail\.proton\.me/'), 'Proton Mail'),
]


# The pages a file is saved FROM by the page itself (3.6.1): those of Outlook on the web, which new Outlook shows in WebView2 -
# a file saved from a message there carries a mark naming the message's page (the team's image). Narrower than WEBMAIL_PAGES,
# which says where a download started (a referrer or a tab): a page under /mail of an Outlook host (review of the 3.6.1 change:
# a calendar file under /owa, and pages of Gmail, Yahoo Mail and Proton Mail, were read as pages a file was saved from, where no
# such save has been seen). outlook.cloud.microsoft is Microsoft's newer address of the same application; no file saved from
# it has been seen either.
PAGE_SAVE_PAGES = [
    (re.compile(r'^https?://(?:outlook\.office\.com|outlook\.office365\.com|outlook\.live\.com|outlook\.cloud\.microsoft)'
                r'/mail(?:[/?#]|$)'), 'Outlook on the web'),
]


# The mail client that shows the pages of each webmail service: a mark naming such a page on a file that client wrote is its
# own (3.6.1; new Outlook is Outlook on the web in WebView2).
PAGE_CLIENTS = {'Outlook on the web': 'Outlook (new)'}


def image_name(path):
    # Reduce a full Windows image path to its lower-case executable name.
    # Both slash styles occur in logs, so normalise before splitting.
    return (path or '').replace('/', '\\').rsplit('\\', 1)[-1].casefold()



def client_for_image(image, command_line=None, parent_image=None):
    # Map a process to an email client, or None if it is not one.
    # New Outlook runs inside WebView2, so msedgewebview2.exe counts only when hosted by olk.exe.
    name = image_name(image)
    if name in EMAIL_CLIENT_IMAGES:
        return EMAIL_CLIENT_IMAGES[name]
    if name == WEBVIEW_HOST:
        if '--webview-exe-name=olk.exe' in (command_line or '').casefold() or image_name(parent_image) == 'olk.exe':
            return 'Outlook (new)'
    return None



def classify_cache_path(path, extra_folders=()):
    # Say whether a path is inside (or is) a mail client's attachment cache.
    # extra_folders are registry-recorded OutlookSecureTempFolder values for that machine.
    norm = normalize_path(path).casefold()
    for pattern, client, kind in CACHE_PATTERNS:
        match = pattern.match(norm)
        if match and (len(norm) == match.end() or norm[match.end()] == '/'):
            return {'client': client, 'kind': kind, 'user': match.group('user'),
                    'root': norm[:match.end()], 'inside': len(norm) > match.end()}
    for folder in extra_folders:
        root = normalize_path(folder['path']).casefold()
        if norm == root or norm.startswith(root + '/'):
            return {'client': 'Outlook (classic)', 'kind': 'OutlookSecureTempFolder (registry)',
                    'user': folder.get('user'), 'root': root, 'inside': norm != root}
    return None



def webmail_attachment_service(url):
    # Return the webmail service name if a URL is a known attachment-download endpoint.
    # These are URL-shape heuristics; the report always shows the URL that matched.
    lowered = (url or '').strip().casefold()
    for pattern, service in WEBMAIL_ATTACHMENT_URLS:
        if pattern.match(lowered):
            return service
    return None



def page_save_service(url):
    # Return the webmail service if a URL is a page a file is saved from by the page itself (PAGE_SAVE_PAGES), else None.
    # Whether the file was saved from it is decided with the other records (email_attachments.correlation.page_marks).
    lowered = (url or '').strip().casefold()
    for pattern, service in PAGE_SAVE_PAGES:
        if pattern.match(lowered):
            return service
    return None



def webmail_page_service(url):
    # Return the webmail service if a URL is a webmail application page (referrer or tab).
    # Used only as context, because a link in a message also has a webmail referrer.
    lowered = (url or '').strip().casefold()
    for pattern, service in WEBMAIL_PAGES:
        if pattern.match(lowered):
            return service
    return None



def same_attachment_name(candidate, target):
    # Compare filenames the way mail clients rename duplicates in their cache folders.
    # 'report (2).docx' and 'report[3].docx' match 'report.docx'; the match is name-only evidence.
    cand, want = (candidate or '').casefold(), (target or '').casefold()
    if not cand or not want:
        return False
    if cand == want:
        return True
    stem, dot, ext = want.rpartition('.')
    if not dot:
        stem, ext = want, ''
    suffix = (r'\.' + re.escape(ext)) if dot else ''
    return re.fullmatch(re.escape(stem) + r'(?: \(\d+\)|\[\d+\])' + suffix, cand) is not None



def names_on_volume(text, tail, letter, home):
    # True when 'text' (a command line or an image path, case-folded) names the file whose path without
    # its drive letter is 'tail', on the volume being examined: the tail must follow that volume's drive
    # letter ('letter'), or - with no letter in front of it - the record must lie on that volume ('home').
    # A record on C: that names C:\\x\\a.pdf is not about the file D:\\x\\a.pdf.
    start = text.find(tail)
    while start >= 0:
        before = text[max(0, start - 2):start]
        if len(before) == 2 and before[1] == ':' and before[0].isalpha():
            if letter and before[0] == letter.casefold():
                return True
        elif home:
            return True
        start = text.find(tail, start + 1)
    return False



def windows_tail(path):
    # Turn an image path into the backslash form found inside command lines.
    # '/Users/Sam/x.docx' -> '\users\sam\x.docx', which matches 'C:\Users\Sam\x.docx' in a log.
    return normalize_path(path).replace('/', '\\').casefold()
