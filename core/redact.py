"""A redacted copy of a report, for demonstration (3.7, review of the team's 3.6.1 reports, point 6).

    python -m core.redact REPORT.json OUT_FOLDER [--also VALUE ...] [--addresses] [--strict]

A report holds the values of the system it describes: account names in paths (C:\\Users\\<name>), the computer's
name, account SIDs, e-mail addresses, the ids of Outlook (Exchange) messages and conversations in web addresses, the
tokens and other parameter values of web addresses, the examiner's name and case ids, the folders of the examiner's own
machine. To show a result to others - a talk, a demonstration - this module writes a copy in which such values are
replaced by a placeholder of their kind (<user-1>, <host-1>, <email-1>, <outlook-id-1>, <sid-1>, <token-1> ...): the same
value by the same placeholder wherever this module finds it, so that the chain still reads as one. Hashes, record
numbers, offsets and times are kept: the copy is not written if one of them would change, in a field of its own or
inside a text or an identifier.

What is replaced, in the forms recognised (3.7, check of the export, G5-G13):
* an account folder after \\Users\\ (one or two backslashes), /Users/, /home/, and after their percent-encoded forms
  (%5CUsers%5C, %2FUsers%2F); a 'profile' field that names an account (not a browser's profile, 'Default', 'Profile 1');
* the value of a field that holds an account, a computer or a case field - the E01 header's examiner, case and evidence
  numbers too, and with --strict a device - and the computer of a UNC path (\\\\SERVER\\share) or a MountPoints2 key;
* e-mail addresses, SIDs of local and domain accounts (S-1-5-21-...) and of Entra ID accounts (S-1-12-1-...), Outlook ids,
  as written and percent-encoded (a text that holds escapes is matched decoded, once and twice, with the bounds of the
  decoded name, and the escapes a match stands for are replaced), an address also in the form OneDrive gives a personal
  site (name_domain_com);
* a value that a system stored in a code page other than UTF-8 also in the forms the tool writes it: its bytes that are
  no UTF-8 as escapes (Ren\\xe9_CV.txt, the name of a tar member stored in latin-1), read as cp437 (the name of a ZIP
  member without the UTF-8 flag) or as cp1252 (an 8-bit string of an Outlook message); an account folder that holds such
  escapes is found whole (3.7, fifth check of the archive search breakdown, X1);
* the value of a web address's parameter or fragment of eight or more characters (and every value of a known token
  parameter: code, token, sig ...), unless the parameter is a harmless one (HARMLESS) or its value is itself a web
  address, whose own parameters are then replaced;
* every value found so, or given with --also, also wherever else it stands as a whole word - a value that cannot be
  mistaken for a number: three or more characters with a letter (of any script), or six or more, or found by its form. A
  word is whole against the letters and digits of its own script ('Kenjiの写真.jpg' holds Kenji, 'Ивановы' does not hold
  Иван) - Latin (with its IPA letters and ligatures), Greek, Cyrillic, Armenian, Georgian, Hebrew, Arabic, the Indic
  scripts, Ethiopic and fullwidth Latin; any other script's by any letter or digit - and a value in a script written
  without spaces (Han, kana, Hangul, Thai, Lao, Myanmar, Khmer, Tibetan) is replaced wherever it stands. A combining mark
  belongs to the letter before it ('Rene' is no word of a decomposed 'Renée', 'राम' none of 'रामेश'), a name is found
  composed and decomposed (as macOS names files) and in fullwidth letters ('Ｋｅｎｊｉ'), and a preposition written onto a
  name (Arabic 'لمحمد', Hebrew 'לדוד') makes it part of a longer word, where it is not replaced (3.7, fifth check);
* except a name - of an account, a computer or the case - that is also a common word: a word of the tool's sentences
  ('user', 'program', 'mark'), an account Windows or a computer maker creates ('admin', 'owner', 'Dell'), or a word of
  Windows' own names (a fixed list of its folders, programs, registry keys and components - 'Defender' of 'Windows
  Defender' - and the event providers the report names); and a name shorter than three characters ('Al', 'HP'). Such a
  name is replaced where it was found (profile folders, its fields, the computer of a share), after its computer or domain
  (<host-1>\\name) and, an account, in the fields of a mail (to, from, sender, subject, attachments) and in the texts of
  them that the tool repeats (a subject in a statement, an attachment's name in a path); not wherever else it stands as a
  word, where it may be the tool's sentence, a system path or a recorded command line (3.7, second check of the export,
  SK1, and the checks of that change). The copy then says how many such names still stand in it as a word; --also NAME
  replaces one wherever it stands, however short, under its own placeholder. A name of digits alone ('1001') is replaced
  only where it was found.
--addresses replaces IP addresses too; --strict also volume serial numbers, GUIDs (of partitions, volumes and Sysmon
processes) and device instance ids. The free text of an E01 header (its notes and description) is left out. A name inside
a file name, a subject or a sentence is found only where it stands as a whole word, a name that is a common word or short
outside the fields of a mail only where the copy says so: read the copy before you show it.

The copy is marked as what it is - a redacted copy for demonstration, not the evidence record - in its JSON
('redaction'), at the top of its HTML report and in a column of its timeline. The original report is the record: the copy
keeps the original's findings digest as redaction.original_findings_sha256 to name it, and gives no findings digest of its
own. Nothing is written while a value of a kind this module finds is still in the copy where it replaces it - as written,
percent-decoded or with its byte escapes undone - or when a hash, a record number, an offset or a time would change.
"""
from __future__ import annotations

import argparse
import ast
import copy
import functools
import json
import os
import re
import sys
import unicodedata
import uuid
from pathlib import Path
from urllib.parse import quote, unquote

from core.utils import readable_value

# Folders under \Users that name no account.
NOT_ACCOUNTS = {'public', 'default', 'default user', 'all users', 'defaultapppool', 'desktop.ini'}
# The fields that hold an account (as DOMAIN\name or a name), those that hold a computer's name, the case's fields (the
# tool's own and those of an E01 header).
ACCOUNT_FIELDS = {'user', 'subjectusername', 'targetusername', 'os_account', 'account', 'username', 'profile'}
HOST_FIELDS = {'hostname', 'computer', 'host_name', 'workstationname', 'subjectdomainname', 'targetdomainname', 'machine_id',
               'net_name'}
CASE_FIELDS = ('examiner', 'case_id', 'evidence_id', 'examiner_name', 'case_number', 'evidence_number')
# A 'profile' field holds the account a registry hive belongs to (MountPoints2 entries) or a browser's profile, which names
# no one ('Default', 'Profile 1', 'Guest Profile', a Firefox 'xxxxxxxx.default-release').
BROWSER_PROFILE = re.compile(r'(?i)(?:default|guest profile|system profile|profile \d+|[a-z0-9]+\.default(?:-[a-z]+)*)')
# Accounts that are Windows' own, never a person's.
SERVICE_ACCOUNTS = {'nt authority', 'system', 'local service', 'network service', 'font driver host', 'window manager'}
# An identifier found by its form (an Outlook id, all ASCII) may follow a separator, a letter of another script, or a
# percent-encoded character, once or twice encoded (the 'F' of '%2F' or of '%252F' is no part of it); not an ASCII letter
# or digit. 3.7 (fourth check of the export, R1): any letter counted, and an id written right after Japanese text was not
# found.
BEFORE = r'(?:(?<![A-Za-z0-9])|(?<=%[0-9A-Fa-f]{2})|(?<=%25[0-9A-Fa-f]{2}))'
# A found value stands as a whole word where no letter or digit of the script of its first character stands before it, and
# none of the script of its last character after it ('_' and '-' are no part of a word: 'Sam_notes.txt', 'PC-7'); a letter
# of another script does not join it ('Kenjiの写真.jpg' holds Kenji, 'AliceДокументы' Alice), and a script written
# without spaces between words (Han, kana, Hangul, Thai, Lao, Myanmar, Khmer, Tibetan) bounds no value ('张小明的简历.docx'
# holds 张小明). A combining mark belongs to the letter before it, of whatever script it is used with: 'Rene' is no word of
# 'Rene\\u0301e' (Renée in decomposed form), 'राम' none of 'रामेश', whose vowel sign follows it. A script not listed is bounded
# by any letter or digit. 3.7 (third check of the export, F2): only ASCII letters and digits counted, so that 'Иван' was a
# word inside 'Ивановы'; the fourth check (R1): then every script's letters counted, and a name beside a letter of another
# script was no longer replaced. Fifth check: the marks of Latin, Greek and Cyrillic and the vowel signs of the Indic
# scripts bounded nothing, the Latin letters beyond U+024F (IPA, 'ɡ'; the ligature 'ﬁ') were letters of no script, and
# Arabic, Hebrew and the Indic scripts were bounded by the letters of any script.
# Each script's blocks; of them its letters, marks and digits bound a word (letter_class), not its punctuation (the Indic
# dandas, the Arabic comma and full stop end a word). The marks every script is written with (U+0300-U+036F ...) are
# Latin's, Greek's, Cyrillic's and Armenian's. 'unspaced' is taken whole: it bounds nothing.
COMBINING = ((0x300, 0x36f), (0x1ab0, 0x1aff), (0x1dc0, 0x1dff), (0x20d0, 0x20ff), (0xfe20, 0xfe2f))
SCRIPT_SPANS = (('latin', ((0x30, 0x39), (0x41, 0x5a), (0x61, 0x7a), (0xaa, 0xaa), (0xb5, 0xb5), (0xba, 0xba), (0xc0, 0x2ff),
                           (0x1d00, 0x1dbf), (0x1e00, 0x1eff), (0x2c60, 0x2c7f), (0xa720, 0xa7ff), (0xab30, 0xab6f),
                           (0xfb00, 0xfb06)) + COMBINING),
                ('cyrillic', ((0x400, 0x52f), (0x1c80, 0x1c8f), (0x2de0, 0x2dff), (0xa640, 0xa69f)) + COMBINING),
                ('greek', ((0x370, 0x3ff), (0x1f00, 0x1fff)) + COMBINING),
                ('armenian', ((0x530, 0x58f), (0xfb13, 0xfb17)) + COMBINING),
                ('hebrew', ((0x590, 0x5ff), (0xfb1d, 0xfb4f))),
                ('arabic', ((0x600, 0x6ff), (0x750, 0x77f), (0x870, 0x8ff), (0xfb50, 0xfdff), (0xfe70, 0xfeff))),
                ('indic', ((0x900, 0xdff), (0x1cd0, 0x1cff), (0xa8e0, 0xa8ff))),
                ('georgian', ((0x10a0, 0x10ff), (0x1c90, 0x1cbf), (0x2d00, 0x2d2f))),
                ('ethiopic', ((0x1200, 0x139f), (0x2d80, 0x2ddf))),
                ('fullwidth', ((0xff10, 0xff19), (0xff21, 0xff3a), (0xff41, 0xff5a))))
UNSPACED = (r'\u0e00-\u0eff\u0f00-\u0fff\u1000-\u109f\u1100-\u11ff\u1780-\u17ff\u3040-\u30ff\u3130-\u318f\u31f0-\u31ff'
            r'\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff\uff65-\uff9f\U00020000-\U0003134f')


def letter_class(spans):
    # The code points of 'spans' ((first, last) pairs) that are no punctuation, symbol or space - its letters, marks and
    # digits, and the code points not yet assigned, which keep the ranges few - as the ranges of a character class
    # ('\\u0900-\\u0963\\u0966-...'): what bounds a word of that script (SCRIPT_SPANS). The categories are those of the
    # running interpreter's Unicode tables.
    ranges, first, last = [], None, None
    for code in sorted({code for low, high in spans for code in range(low, high + 1)}):
        if unicodedata.category(chr(code))[0] in 'PSZ':
            continue
        if last is not None and code == last + 1:
            last = code
            continue
        if first is not None:
            ranges.append((first, last))
        first = last = code
    if first is not None:
        ranges.append((first, last))
    escape = lambda code: f'\\u{code:04x}' if code <= 0xFFFF else f'\\U{code:08x}'  # noqa: E731
    return ''.join(escape(low) if low == high else f'{escape(low)}-{escape(high)}' for low, high in ranges)


# A script's letters, digits and own marks (SCRIPT_LETTERS: what a value's first or last character is told by), and what joins
# a value of the script at its edge into a longer word (SCRIPT_BOUNDS: those, ASCII digits, and the marks every script is
# written with). An edge that is one of those marks ('Rene\\u0301', decomposed) is bounded by any letter, digit or mark
# (COMBINING_BOUND); a character of no listed script by any letter or digit, a mark (no letter or digit) by an ASCII one.
SCRIPT_LETTERS = tuple((name, letter_class(tuple(span for span in spans if span not in COMBINING))) for name, spans in SCRIPT_SPANS) \
    + (('unspaced', UNSPACED),)
SCRIPT_BOUNDS = {name: '0-9' + letter_class(spans) for name, spans in SCRIPT_SPANS}
COMBINING_LETTERS = letter_class(COMBINING)
COMBINING_BOUND = r'(?:[^\W_]|[' + COMBINING_LETTERS + '])'
LISTED = ''.join(letters for _, letters in SCRIPT_LETTERS) + COMBINING_LETTERS
SCRIPTS = tuple((name, re.compile('[' + letters + ']')) for name, letters in SCRIPT_LETTERS)
# How 're' folds a character under IGNORECASE (fold): its simple lower case, and the characters it takes as the same
# besides ('i' and 'ı', 's' and 'ſ'); from 're' itself where it says so, else from str.lower one character for one.
try:
    from _sre import unicode_tolower as LOWER
except ImportError:                                  # an interpreter without it: str.lower, one character for one
    LOWER = lambda code: ord(chr(code).lower()) if len(chr(code).lower()) == 1 else code  # noqa: E731
try:
    from re._casefix import _EXTRA_CASES as EXTRA_CASES
except ImportError:                                  # Python before 3.11 keeps them in sre_compile
    try:
        from sre_compile import _ignorecase_fixes as EXTRA_CASES
    except ImportError:
        EXTRA_CASES = {}
# The levels of alternation()'s tree written as nested groups; below them the texts are a plain alternation (3.7, fourth
# check of the export, R6: 330 to 1000 levels made re.compile run out of recursion).
DEPTH = 40
PERCENT_BEFORE = r'(?<=%[0-9A-Fa-f]{2})|(?<=%25[0-9A-Fa-f]{2})'
# The bounds of a whole word, written once for every value (alternation): the script of the first character of a match
# chooses what may not stand before it, and that of its last character what may not stand after it (SCRIPT_LETTERS; a
# mark - a character that is no letter or digit - is bound by an ASCII letter or digit, a letter of a script not listed by
# any letter or digit; a script written without spaces bounds nothing). 3.7 (fourth check of the export, R1); written once
# rather than per value, as compiling thousands of copies of these classes took seconds. The characters of the bounds are
# compared as they stand ('(?-i:'), not as IGNORECASE folds them: it takes the micro sign of the Latin letters for the Greek
# mu, and 'Μαρία' was a word inside 'Αναμαρία' (fifth check).
# Each branch is taken for its own edges only (the fifth check: a script's branch refused 'राम' before its vowel sign, and
# the branch of the scripts not listed, which asked nothing of the edge, took it).
WORD_START = ('(?-i:(?:' + ''.join(f'(?=[{letters}])(?:(?<![{SCRIPT_BOUNDS[name]}])|{PERCENT_BEFORE})|' for name, letters in SCRIPT_LETTERS
                                   if name != 'unspaced')
              + '(?=[' + dict(SCRIPT_LETTERS)['unspaced'] + '])|'
              + f'(?=[{COMBINING_LETTERS}])(?:(?<!{COMBINING_BOUND})|{PERCENT_BEFORE})|'
              + f'(?![{LISTED}])' + r'(?=[\W_])(?:(?<![A-Za-z0-9])|' + PERCENT_BEFORE + ')|'
              + f'(?![{LISTED}])' + r'(?:(?<![^\W_])|' + PERCENT_BEFORE + ')))')
WORD_END = ('(?-i:(?:' + ''.join(f'(?<=[{letters}])(?![{SCRIPT_BOUNDS[name]}])|' for name, letters in SCRIPT_LETTERS if name != 'unspaced')
            + '(?<=[' + dict(SCRIPT_LETTERS)['unspaced'] + '])|'
            + f'(?<=[{COMBINING_LETTERS}])(?!{COMBINING_BOUND})|'
            + f'(?<![{LISTED}])' + r'(?<=[\W_])(?![A-Za-z0-9])|'
            + f'(?<![{LISTED}])' + r'(?![^\W_])))')
PATTERNS = (
    ('email', re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')),
    # The personal site OneDrive gives an account names its address: https://contoso-my.sharepoint.com/personal/kim_lee_contoso_com
    ('email', re.compile(r'(?i)(?<=-my\.sharepoint\.com/personal/)[^/?#\s"\'<>%]+')),
    ('sid', re.compile(r'\bS-1-(?:5-21|12-1)-\d+(?:-\d+){2,4}(?![0-9])')),
    ('outlook-id', re.compile(BEFORE + r'A[AQ][A-Za-z0-9]{2}[A-Za-z0-9+/=_%-]{40,}')),
)
KINDS = ('user', 'host', 'email', 'sid', 'outlook-id', 'token', 'case', 'given', 'address', 'guid', 'device')
PLACEHOLDER = re.compile(r'<(?:' + '|'.join(re.escape(kind) for kind in KINDS) + r')-\d+>', re.IGNORECASE)
# A parameter of a web address and its value: after ?, & or # (or their percent-encoded forms), up to the next of them; a
# placeholder is one value.
QUERY = re.compile(r'(?i)((?:[?&#]|%3F|%26|%23)([A-Za-z0-9_.~-]{1,64})(?:=|%3D))(' + PLACEHOLDER.pattern + r'|.+?)(?=$|[&#\s"\'<>]|%26|%23)')
# Parameters whose every value is a token, however short; and parameters whose values name no one, kept however long.
TOKEN_NAMES = {'x-owa-canary', 'canary', 'token', 'access_token', 'id_token', 'refresh_token', 'sig', 'signature', 'code',
               'session', 'key', 'tempauth', 'x-amz-credential', 'x-amz-security-token', 'x-amz-signature', 'sdata', 'data'}
HARMLESS = {'nativeversion', 'oobeRedirect'.casefold(), 'translate', 'apiversion', 'thumbnailtype', 'export', 'download', 'dl',
            'format', 'lang', 'locale', 'version', 'v', 'type', 'mode'}
LONG_VALUE = 8
ADDRESS = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
GUID = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')
# An account folder: after \Users\ or \Documents and Settings\ (one or more backslashes: a command line may double them),
# after their percent-encoded forms (once or twice encoded), or after /Users/, /home/ or /Documents and Settings/ at the
# start of a path, also of a drive seen from WSL or Git Bash (/mnt/c/Users/, /c/Users/). The name runs to the next
# separator, or, at the end of a path, to a space or a punctuation mark. 3.7 (check of the SK1 change, V1, V4): the forms
# of WSL, Git Bash, Windows XP and of a path encoded twice were not profile folders. A name that runs to a separator is
# one an account may have: up to six words, one space between them, none at its end, and none of the marks Windows
# refuses in an account's name (; , [ ] = +) - 3.7 (third check of the export, F7): it ran over a sentence to the next
# path ('/mnt/c/Users/Alice 149678 bytes; then /tmp/x'), and the numbers in it were lost unseen as part of the name. The
# fourth check (R3, R5): a word that begins with a digit still made part of the name ('/mnt/c/Users/Alice 2024/'), and four
# words cut a name of five ('Ana de la Cruz Paz'): up to six words now, none of them after the first beginning with a digit
# (a name of one word may). The fifth check (F8): between backslashes - the form of Windows' own profile folders - a word
# of the name may begin with a digit ('C:\\Users\\Kim Lee 2nd\\', '2Pac Shakur'), and the first word may anywhere; before a
# '/' a later one still may not ('/mnt/c/Users/Alice 2024/', 'C:\\Users\\Alice 4096 bytes/sector').
PROFILE = re.compile(r'''(?i)((?:\\+(?:users|documents and settings)\\+)|(?:%5c(?:%5c)?users%5c(?:%5c)?)|(?:%2fusers%2f)|'''
                     r'''(?:%255c(?:%255c)?users%255c(?:%255c)?)|(?:%252fusers%252f)|'''
                     r'''(?:(?:^|(?<=[\s'"(=:]))/(?:(?:mnt/)?[a-z]/)?(?:users|home|documents and settings)/))'''
                     r'''((?:(?<=\\)|(?<=%5[cC]))[^\\/:*?"<>|\r\n%\s;,\[\]=+]+(?: [^\\/:*?"<>|\r\n%\s;,\[\]=+]+){0,5}(?=\\|%5[cC])'''
                     r'''|(?:[^\\/:*?"<>|\r\n%\s;,\[\]=+]+(?: (?![0-9])[^\\/:*?"<>|\r\n%\s;,\[\]=+]+){0,5}'''
                     r'''|[^\\/:*?"<>|\r\n%\s;,\[\]=+]+)(?=\\|/|%5[cC]|%2[fF]|%25)'''
                     r'''|[^\\/:*?"<>|\r\n\s',;()\[\]%]+)''')
# The computer of a UNC path (not a device path, \\?\ or \\.\), and of a MountPoints2 key of a network share (##SERVER#share).
UNC = re.compile(r'''(?:^|(?<=[\s'"=(,]))\\\\([A-Za-z0-9][A-Za-z0-9_.-]{0,62})\\''')
MOUNT = re.compile(r'##([^#\\/]+)#')
# Kinds found by their form (and values the examiner gave), replaced wherever they stand.
BY_FORM = ('email', 'sid', 'outlook-id', 'address', 'guid', 'given')
# A key that is a field name the tool gives (letters, digits, underscores, spaces); any other key is an identifier made from
# the evidence - a source id such as 'vol@1/SQLITE:/Users/<name>/...' - and is redacted like a value (3.7, found by the
# front end's check: such keys kept the account name).
PLAIN_KEY = re.compile(r'[A-Za-z_][A-Za-z0-9_ ]*')
# The hashes and numbers of a text that must never change (a time is its numbers); standing as words of their own.
TOKENS = re.compile(r'(?<![A-Za-z0-9])(?:[0-9a-fA-F]{32,128}|\d+)(?![A-Za-z0-9])')
# The free text of an E01 header: it may name anyone, and is left out of the copy.
FREE_TEXT = ('notes', 'description')
# Account and computer names that are words whatever the tool's texts hold: the accounts Windows, its makers and their
# users create, the names of computer makers, and words of Windows' own names (3.7, second check of the export, SK1; the
# check of that change, V2: makers' names were missing).
COMMON_ACCOUNTS = {'user', 'users', 'admin', 'administrator', 'administrators', 'owner', 'guest', 'test', 'student',
                   'teacher', 'default', 'defaultuser0', 'defaultaccount', 'public', 'home', 'pc', 'windows', 'microsoft',
                   'system', 'program', 'files', 'temp', 'office', 'support', 'service', 'backup', 'demo', 'kiosk', 'dell',
                   'lenovo', 'hp', 'asus', 'acer', 'toshiba', 'samsung', 'sony', 'msi', 'fujitsu', 'huawei', 'surface'}
# The domain part of an account that names no computer and no one: an Entra ID or Microsoft account, a workgroup (3.7,
# check of the SK1 change, V3: 'AzureAD' was replaced in the tool's sentence 'Entra ID (AzureAD) account').
GENERIC_DOMAINS = {'azuread', 'workgroup', 'microsoftaccount', 'builtin', 'nt service', 'iis apppool', 'mshome'}
# A word: what the tool's texts are made of, and what a name is compared with.
WORD = re.compile(r'[A-Za-z][A-Za-z0-9]*')
# The words of Windows' own names, folded: the folders of C:\Windows, the program folders and ProgramData that Windows
# and Microsoft's programs make, their programs, the keys of the registry the tool reads, the folders of a profile and of a
# browser's profile, Windows' components and event channels, and the programs most often installed. A name that is one of
# them stands in those names too ('Defender' of 'C:\Program Files\Windows Defender', 'Player' of 'Windows Media Player';
# check of the SK1 change, V2), where a replacement wherever it stands as a word would change them. A fixed list - 3.7
# (third check of the export, F1): the words of the folders of every path of the report under C:\Windows, the program
# folders, ProgramData or HKLM were taken, and with them the folders of other programs and of people under ProgramData,
# HKLM\SOFTWARE and Start Menu\Programs, a share after a program's path in a command line ('xcopy.exe /E \\NAS7\Alice\docs'),
# the words of a sentence after an event provider and '/windows/' in a web address: an ordinary person's name became a
# common word, and the copy kept it. Not 'sam' (the SAM hive), which is a person's name too.
WINDOWS_WORDS = frozenset('''
    windows microsoft system system32 syswow64 sysnative winsxs program files programdata x86 x64 common shared
    addins appcompat apppatch appreadiness assembly bcastdvr boot branding cbstemp containers csc cursors debug diagnostics
    digitallocker downloaded dtcinstall elambkup fonts gamebarpresencewriter globalization help identitycrl ime
    immersivecontrolpanel inf inputmethod installer l2schemas languageoverlaycache livekernelreports logs media net migration
    modemlogs ocr offline web pages panther performance pla policydefinitions prefetch printdialog provisioning registration
    remotepackages rescache resources schcache schemas security serviceprofiles servicestate servicing setup shellcomponents
    shellexperiences skb softwaredistribution speech onecore systemapps systemresources systemtemp tapi tasks temp textinput
    tracing twain vss waas advancedinstallers applocker appmgmt appraiser appv bestpractices catroot catroot2 codeintegrity
    com config configuration ddfs diagsvcs dism downlevel drivers driverstate driverstore dsc etc filerepository fxstmp
    grouppolicy grouppolicyusers ias icsxml inetsrv ipmi logfiles lxss macromed msdtc mui ndf networklist oobe openssh
    perceptionsimulation printing admin scripts ras rastoast recovery restore securebootupdates sru spool sppui sysprep
    systemresetplatform migrated wbem wcn wdi winbiodatabase winbioplugins windowspowershell winevt winmetadata winrm
    systemprofile sleepstudy wfp smi sms store v1 en us
    cmd powershell pwsh rundll32 svchost explorer msiexec wscript cscript mshta regsvr32 certutil bitsadmin schtasks
    taskhostw conhost dllhost wmic consent sihost smss csrss wininit winlogon services lsass lsa spoolsv searchindexer
    searchprotocolhost searchfilterhost msmpeng mpcmdrun nissrv smartscreen runtimebroker backgroundtaskhost notepad regedit
    mspaint calc wordpad hh xcopy robocopy reg sc net1 tasklist taskkill whoami ipconfig netsh nslookup ping curl tar expand
    extrac32 makecab ftp telnet mstsc msedge msedgewebview2 iexplore olk winword excel powerpnt onenote msaccess mspub
    internet update health tools modifiablewindowsapps reference assemblies uninstall information defender advanced threat
    protection mail player multimedia platform nt photo viewer portable devices sidebar windowsapps office office15
    office16 root vfs programfilesx64 programfilesx86 programfilescommonx64 programfilescommonx86 ink designer msinfo
    accessories tabletextservice edge edgeupdate edgecore edgewebview application onedrive teams msteams outlook
    outlookforwindows dotnet msbuild iis express clicktorun wekyb3d8bbwe package cache packages regid ssh usoprivate
    usoshared start menu programs wer reportarchive reportqueue caches devicemetadatacache templates
    windowsholographicdevices scans network downloader crypto rsa machinekeys diagnosis search data applications
    administrative maintenance startup ease access
    hklm hkey local machine hkcr classes hkcu current hku software currentcontrolset controlset001 controlset002
    controlset003 control enum session manager appcompatcache mounteddevices select wpa bam dam state usersettings
    currentversion policies run runonce userdata products clsid appid interface typelib wow6432node windowsupdate wow64
    recentdocs userassist mountpoints2 typedpaths shellbags bagmru bags shell shellnoroam mru opensavepidlmru
    lastvisitedpidlmru comdlg32 wordwheelquery runmru ntuser usrclass dat amcache inventoryapplicationfile
    inventoryapplication file syscache
    users appdata locallow roaming desktop documents downloads pictures music videos favorites links contacts searches
    saved games recent automaticdestinations customdestinations sendto inetcache inetcookies history temporary content ie5
    webcache thumbcache libraries objects user default profile code gpucache cookies storage indexeddb sessions extensions
    sync service worker cachestorage scriptcache webview2 ebwebview
    word powerpoint access publisher visio project skype cortana xbox bing msn live hotmail exchange sharepoint azure
    azuread entra intune sysinternals sysmon bitlocker hyper wsl paint photos calculator camera clock alarms weather news
    maps people calendar terminal snipping feedback hub mixed reality phone link copilot widgets gamebar
    operational analytic kernel general power process registry taskscheduler bits client dns wmi activity core time
    profiles partition ntfs disk eventlog restartmanager experience uac firewall terminalservices localsessionmanager
    remoteconnectionmanager rdpcorets pnp userpnp driverframeworks usermode devicesetupmanager windowsupdateclient api
    eventsystem gpsvc deviceguard auditing
    google chrome mozilla firefox brave bravesoftware vivaldi opera adobe acrobat reader java oracle vmware virtualbox zoom
    slack dropbox winrar zip nanazip peazip videolan vlc python git thunderbird keepass putty winscp filezilla
'''.split())
# The name of a Windows event provider, and of a channel of more than one word ('Microsoft-Windows-Windows Defender/
# Operational'): Windows' own words. 3.7 (third check of the export, F1): the name ran on through a sentence ('...Auditing
# 4624 logon of Alice from PC-7'), whose words became Windows' own.
PROVIDER = re.compile(r'Microsoft-Windows-[A-Za-z0-9-]+(?:(?: [A-Za-z0-9-]+){1,4}'
                      r'(?=/(?:Operational|Admin|Analytic|Debug|Diagnostic|Performance|Tracing|Verbose)\b))?')
# The fields of a mail that may name a person by an account name that is also a common word or a short name ('Hi Mark',
# 'Mark <mark@...>', 'Mark CV.docx'), and every text under one (the name of an attachment in an object under
# 'attachment'): such a name is replaced there too (check of the SK1 change, V1; 3.7, third check of the export, F5: the
# sender's name and the texts of an object under such a field kept it).
PERSON_FIELDS = {'to', 'from', 'cc', 'bcc', 'sender', 'sender_name', 'recipient', 'recipients', 'subject', 'attachment',
                 'attachments', 'attachment_name', 'display_name', 'display_from', 'display_to'}
# The texts of an object under such a field that may name the person: its name, file name and title - not its content
# type, method, hash or store ('application/vnd.ms-excel' under an attachment names no account 'Excel').
PERSON_TEXTS = {'name', 'filename', 'file_name', 'display_name', 'title'}
# What a sentence of the tool holds that is none of its words: the name of an option ('--usn-max-mb'), an HTML tag
# ('<li>') and a format field ('{name}', '{count:,}'). 3.7 (third check of the export, F10): 'Max' and 'Li' were words of
# the tool's sentences for that, and common words.
NOT_WORDS = re.compile(r'(?<![\w-])--?[A-Za-z][\w-]*|</?[A-Za-z][^<>]*>|\{[\w.\[\]]*(?:![rsa])?(?::[^{}\s]*)?\}')
# A text that is style rules alone ('color: white; margin: 0'), one at least ended by ';': no sentence of the tool ('inferred:
# the write is recorded' is one).
STYLE_RULES = re.compile(r'\s*(?:[a-z-]+\s*:\s*[^;:]+;\s*)+(?:[a-z-]+\s*:\s*[^;:]+)?\s*')
# The longest text kept after a profile folder's name, to tell a name at the end of a path from the start of a longer
# account name found elsewhere ('C:\\Users\\John Smith'): no account's folder is longer.
REST = 300
# The kinds of names that may also be common words: accounts, computers and the case's own names (V3).
NAME_KINDS = ('user', 'host', 'case')


def keys_of(value):
    # Every key of every dict of a report that is not a plain field name (PLAIN_KEY): the identifiers made from the evidence,
    # which the leak check reads as it reads texts.
    if isinstance(value, dict):
        for name, item in value.items():
            if isinstance(name, str) and not PLAIN_KEY.fullmatch(name):
                yield name
            yield from keys_of(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys_of(item)



def strings(value, key=None):
    # Every text of a report with the name of the field that holds it (None for an item of a list), depth first.
    # Keys are names the tool gives, never values of the evidence; they are not changed.
    if isinstance(value, dict):
        for name, item in value.items():
            yield from strings(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item, None)
    elif isinstance(value, str):
        yield key, value


def numbers_of(value):
    # Every number of a report (not a boolean), depth first: the leak check compares them with the values it replaced, so
    # that a value given with --also that is a record number is not left in the copy as a number.
    if isinstance(value, dict):
        for item in value.values():
            yield from numbers_of(item)
    elif isinstance(value, list):
        for item in value:
            yield from numbers_of(item)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        yield value


def decoded(text):
    # A text and its percent-decoded forms (decoded twice, for a web address inside a parameter of another), each once:
    # the detection reads them all, so that a value written %40 or %5C is found by its form (3.7, check of the export, G5).
    forms = [text]
    for _ in range(2):
        later = unquote(forms[-1])
        if later == forms[-1]:
            break
        forms.append(later)
    return forms


def account_parts(text):
    # (domain or computer, account) of a 'DOMAIN\\name' text, or None.
    # Windows' own accounts (NT AUTHORITY\\SYSTEM ...) give None.
    if '\\' not in text or text.count('\\') != 1:
        return None
    domain, name = (part.strip() for part in text.split('\\'))
    if not domain or not name or domain.casefold() in SERVICE_ACCOUNTS or name.casefold() in SERVICE_ACCOUNTS:
        return None
    return domain, name


def field_kind(key, text=None):
    # The kind of value a field holds as a whole ('user', 'host', 'case', 'device'), by the field's name; None for
    # any other field. Device fields (serial numbers, instance ids) hold values only with --strict. A 'profile' field that
    # holds a browser's profile ('Default', 'Profile 1') holds no account.
    field = (key or '').casefold()
    if field == 'profile' and text is not None and BROWSER_PROFILE.fullmatch(text.strip()):
        return None
    if field in ACCOUNT_FIELDS:
        return 'user'
    if field in HOST_FIELDS:
        return 'host'
    if field in CASE_FIELDS:
        return 'case'
    if 'serial' in field or 'instance' in field:
        return 'device'
    return None


# Byte escapes (core.utils.readable writes a byte that is no UTF-8, 0x80 and above, as '\\xe9') and the characters of a name
# with them, up to a separator (a space before a word, as in PROFILE): what follows an account folder that PROFILE cut at
# the backslash of an escape
# (profile_matches).
ESCAPED_NAME = re.compile(r'''(?:\\x[89a-fA-F][0-9a-fA-F])+(?:[^\\/:*?"<>|\r\n%\s;,\[\]=+]| (?=[^\s\\/0-9])|\\x[89a-fA-F][0-9a-fA-F])*''')


def profile_matches(text):
    # The account names in the profile folders of a text (C:\\Users\\<name>\\...), without Windows' own folders, each with
    # whether it ends the path (then it ends at a space: 'C:\\Users\\John Smith' may be 'John') and the text from it on, up
    # to REST characters. A name at the end of a path loses a trailing full stop (the end of a sentence). 3.7 (third check
    # of the export, F3): the whole rest of the text was kept for every folder - quadratic in memory, 2.6 GB for a text of
    # 0.65 MB.
    # A folder whose name holds byte escapes ('C:\\Users\\Ren\\xe9\\...': a name that is not UTF-8, as core.utils.readable
    # writes it) is cut at the backslash of its first escape; the folder with its escapes is an account too (3.7, fifth
    # check of the archive search breakdown, X1: only 'Ren' was found, and the copy kept '<user-1>\\xe9'). A folder of the
    # account whose name begins with such an escape ('x86_tools') is then replaced with it: more is replaced, nothing kept.
    found = []
    for match in PROFILE.finditer(text):
        name = match.group(2).rstrip('.').strip()
        if name and name.casefold() not in NOT_ACCOUNTS:
            ends = not re.match(r'\\|/|%5[cC]|%2[fF]', text[match.end(2):match.end(2) + 3])
            found.append((name, ends, text[match.start(2):match.start(2) + REST]))
            escaped = ESCAPED_NAME.match(text, match.end(2))
            if escaped:
                longer = (match.group(2) + escaped.group()).rstrip('.').strip()
                ends = not re.match(r'\\|/|%5[cC]|%2[fF]', text[escaped.end():escaped.end() + 3])
                found.append((longer, ends, text[match.start(2):match.start(2) + REST]))
    return found


def profile_names(text):
    # The account names in the profile folders of a text, as profile_matches finds them: what the leak check looks for in
    # a copy, where any name left in a profile folder is one the replacement missed.
    return [name for name, _, _ in profile_matches(text)]


def query_values(text):
    # The values of a text's web-address parameters to replace: (parameter, value) for a value of LONG_VALUE or more
    # characters, or of a TOKEN_NAMES parameter, that is no placeholder and no web address (whose own parameters are found
    # in its decoded form), and not of a HARMLESS parameter.
    found = []
    for match in QUERY.finditer(text):
        name, value = unquote(match.group(2)).casefold(), match.group(3)
        if re.match(r'(?i)(?:https?|file)(?::|%3A)', value):
            found += query_values(value)            # an address inside a parameter: its own parameters
        elif any(pattern.fullmatch(unquote(value)) for _, pattern in PATTERNS):
            continue                                # an id, an address, a SID: replaced as what it is (one placeholder)
        elif name not in HARMLESS and not PLACEHOLDER.fullmatch(value) and (name in TOKEN_NAMES or len(value) >= LONG_VALUE):
            found.append((name, value))
    return found


@functools.lru_cache(maxsize=1)
def tool_sentences():
    # The tool's own sentences, folded, without what is none of their words (NOT_WORDS): every string constant of its code
    # that reads as prose (core.audit.application_files, the .py files; not its tests, not its docstrings, and not this
    # module, whose lists of words and messages stand in no report - WINDOWS_WORDS read as a sentence made every word of
    # Windows' own a word of the tool's). What tool_words() takes its words from, and what mail_values() keeps a mail's
    # text out of.
    from core.audit import application_files
    sentences = []
    for path in application_files(Path(__file__).resolve().parent.parent):
        if path.suffix != '.py' or path.resolve() == Path(__file__).resolve():
            continue
        try:
            tree = ast.parse(path.read_text(encoding='utf-8'))
        except (OSError, SyntaxError, UnicodeDecodeError, ValueError):
            continue
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body
                      and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        sentences += [NOT_WORDS.sub(' ', node.value).casefold() for node in ast.walk(tree)
                      if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
                      and prose(node.value)]
    return tuple(sentences)


@functools.lru_cache(maxsize=1)
def tool_words():
    # The words of the tool's own sentences, folded (tool_sentences: an option's name, an HTML tag or a format field makes
    # none). A name that is one of them ('user', 'program', 'mark') also stands in the tool's sentences, which a
    # replacement wherever it stands as a word would change (3.7, SK1). 3.7 (check of that change, V1): every constant was
    # taken, and an XML name space, a style sheet or an option's name made names like 'Win' or 'Max' common words.
    return frozenset(word.casefold() for sentence in tool_sentences() for word in WORD.findall(sentence))


def prose(text):
    # Whether a string constant of the tool reads as a sentence: a space, three words or more besides an option's name, an
    # HTML tag or a format field, and none of the marks of a web address, a style sheet, a script, a page's security policy
    # or a regular expression. 3.7 (third check of the export, F4): a ';' or a format field made a sentence code, and 382 of
    # the tool's sentences - the limitations every report prints among them - gave no words: an account named 'Research' or
    # 'Exchange' was replaced inside them.
    words = NOT_WORDS.sub(' ', text)
    return (' ' in text and len(WORD.findall(words)) >= 3 and '://' not in text and not STYLE_RULES.fullmatch(text)
            and not re.search(r'[{}]|\(\?|\\[dswbAZ]|\[\^|-src\s', words))


def provider_words(report):
    # The words of the Windows event providers and channels a report names (PROVIDER), folded - in every text and
    # identifier, as written and percent-decoded: Windows' own names ('Kernel' of 'Microsoft-Windows-Kernel-Process').
    # One pass over each text (V9: the first form was quadratic in the paths of one text).
    found = set()
    for text in list(keys_of(report)) + [text for _, text in strings(report)]:
        for form in decoded(text):
            for match in PROVIDER.finditer(form):
                found.update(word.casefold() for word in WORD.findall(match.group(0)))
    return found


def short(value):
    # Whether a name holds a letter but is too short to be replaced wherever it stands as a word ('Al', 'HP', '王伟'): such a
    # name is replaced as a name that is a common word is (common_names). 3.7 (third check of the export, F2): it was
    # replaced only where it was found, kept in the fields of a mail, and the copy did not say that it still stood in it.
    # A name of digits alone is replaced only where it was found: elsewhere it may be a number of the evidence.
    return not distinctive('user', value) and any(character.isalpha() for character in value)


def common_names(report, kinds):
    # The names of a report - accounts, computers, the case's own (NAME_KINDS) - that are also common words, as (kind, value
    # folded): one word of the tool's sentences, of COMMON_ACCOUNTS, of Windows' own names (WINDOWS_WORDS) or of the event
    # providers the report names - and the names too short to be replaced wherever they stand (short). They are replaced
    # where they were found - profile folders, the fields that hold them, after their computer, the computer of a share -
    # and an account in the fields of a mail and the texts that repeat them, not wherever they stand as a word: there they
    # may be the tool's sentence, a system path or a recorded command line (3.7, second check of the export, SK1; the check
    # of that change, V1-V3; the third check, F1, F2).
    names = [(kind, value) for kind in NAME_KINDS for value in kinds.get(kind) or []]
    if not names:
        return frozenset()
    words = tool_words() | COMMON_ACCOUNTS | WINDOWS_WORDS | provider_words(report)
    return frozenset((kind, value.casefold()) for kind, value in names
                     if (WORD.fullmatch(value) and value.casefold() in words) or short(value))


def common_left(redacted, kinds, common):
    # The names of 'common' that still stand as a word in a copy - in a text or an identifier, as written or percent-decoded,
    # never inside a placeholder ('<user-1>' holds the word 'user'); the copy's 'redaction' block is the tool's own text.
    # What the copy says it kept.
    forms = sorted({form for kind, value in ((kind, value) for kind in NAME_KINDS for value in kinds.get(kind) or [])
                    if (kind, value.casefold()) in common for form in written_forms(kind, value)}, key=lambda form: -len(form))
    if not forms:
        return []
    pattern = re.compile('(' + PLACEHOLDER.pattern + ')|(' + alternation(forms) + ')', re.IGNORECASE)
    body = {name: item for name, item in redacted.items() if name != 'redaction'}
    left = set()
    for text in list(keys_of(body)) + [text for _, text in strings(body)]:
        for form in decoded(text):
            left.update(unquote(match.group(2)).casefold() for match in pattern.finditer(form) if match.group(2))
    return sorted(left)


def usable(value):
    # Whether a found value names something: a letter or a digit of any script, not '-', 'n/a' or the like, and not a
    # marker in angle brackets (a placeholder, '<removed>'). Only such values are replaced. 3.7 (third check of the export,
    # F2): only an ASCII letter or digit counted, so that an account named in Cyrillic or Chinese ('Иван', '王伟') was not
    # replaced at all, not even in its profile folder.
    value = (value or '').strip()
    return any(character.isalnum() for character in value) and value.casefold() not in ('n/a', 'none', 'unknown') \
        and not (value.startswith('<') and value.endswith('>'))


def found_values(report, also=(), addresses=False, strict=False):
    # The values of a report to replace, by kind: {kind: [value, ...]} in the order first seen, each once (compared as
    # Windows compares names, case-insensitively). Accounts in profile paths and in account fields, computers, e-mail
    # addresses, SIDs, Outlook ids, web-address parameter values, the case's fields; IP addresses and devices and GUIDs on
    # request. A name at the end of a path that is the start of a longer account name found in a path is that name, not one
    # of its own ('C:\\Users\\John Smith' is John Smith, not John: 3.7, check of the export, G6).
    items = list(found_items(report, also, addresses, strict))
    whole = {value.casefold() for kind, value, ends, _ in items if kind == 'user' and not ends}
    kinds, seen = {}, set()
    for kind, value, ends, rest in items:
        value = (value or '').strip()
        if kind in ('token', 'outlook-id', 'email') and '%' in value:
            # One value in its encoded and decoded forms is one value: kept decoded, its encoded forms replaced with it.
            value = unquote(value)
        if ends and any(len(name) > len(value.casefold()) and (rest or '').casefold().startswith(name) for name in whole):
            continue
        if usable(value) and (kind, value.casefold()) not in seen:
            seen.add((kind, value.casefold()))
            kinds.setdefault(kind, []).append(value)
    return kinds


def found_items(report, also, addresses, strict):
    # The (kind, value, ends a path, text from it on) items of a report, in order, with repeats: what found_values() keeps
    # once each. A value is found by its field (accounts, computers, case fields, devices), its place (a profile folder, a
    # web-address parameter, the computer of a UNC path or a MountPoints2 key) or its form (e-mail address, SID, Outlook
    # id, IP address, GUID) - in the text as written and in its percent-decoded forms.
    for key, text in strings(report):
        kind = field_kind(key, text)
        parts = account_parts(text) if kind == 'user' else None
        if parts:
            # The domain of an Entra ID or Microsoft account, or a workgroup, names no computer (3.7, check of SK1, V3).
            if parts[0].casefold() not in GENERIC_DOMAINS:
                yield 'host', parts[0], False, None
            yield 'user', parts[1], False, None
        elif kind == 'user' and '\\' not in text and text.strip().casefold() not in SERVICE_ACCOUNTS:
            yield 'user', text, False, None
        elif (kind in ('host', 'case') or (kind == 'device' and strict)) and text.strip().casefold() not in SERVICE_ACCOUNTS \
                and not (kind == 'host' and text.strip().casefold() in GENERIC_DOMAINS):
            yield kind, text, False, None
        for form in decoded(text):
            for name, ends, rest in profile_matches(form):
                yield 'user', name, ends, rest
            for pattern in (UNC, MOUNT):
                for host in pattern.findall(form):
                    if usable(host):
                        yield 'host', host, False, None
            for kind_name, pattern in PATTERNS:
                for match in pattern.findall(form):
                    yield kind_name, match, False, None
            for _, value in query_values(form):
                yield 'token', value, False, None
            if addresses:
                for match in ADDRESS.findall(form):
                    yield 'address', match, False, None
            if strict:
                for match in GUID.findall(form):
                    yield 'guid', match, False, None
    for value in also:
        yield 'given', value, False, None


def token_like(value):
    # Whether a parameter value looks like a token or an id rather than a word ('download', 'attachment'): sixteen or more
    # characters, letters with digits, or signs of an encoding.
    return len(value) >= 16 or bool(re.search(r'\d', value) and re.search(r'[A-Za-z]', value)) or bool(re.search(r'[%=+/_.-]', value))


def distinctive(kind, value):
    # Whether a value can be replaced wherever it stands as a whole word without touching a hash, a record number,
    # an offset or a time: one found by its form, or of three or more characters with a letter (of any script: 3.7, third
    # check of the export, F2 - 'Иван' was not), or of six or more; a token only of eight or more that looks like one (a
    # short one, '?code=7', or a word, '?action=download', is replaced after its parameter name only).
    if kind in BY_FORM:
        return True
    if kind == 'token':
        return len(value) >= LONG_VALUE and token_like(value)
    return (len(value) >= 3 and any(character.isalpha() for character in value)) or len(value) >= 6


def script_of(character):
    # The script group of a value's first or last character (SCRIPT_LETTERS): its letters and digits make the value part of
    # a longer word. 'other' for a letter of a script not listed, whose bound is any letter or digit; 'mark' for a character
    # that is no letter or digit ('=' ending an id), whose bound is an ASCII letter or digit, as before 3.7; 'unspaced'
    # scripts bound nothing.
    # A script's own marks are its characters (the Indic vowel signs); the marks every script is written with are
    # 'combining', bounded by any letter, digit or such mark (fifth check of the export).
    listed = next((name for name, letters in SCRIPTS if letters.match(character)), None)
    if listed:
        return listed
    if re.match('[' + COMBINING_LETTERS + ']', character):
        return 'combining'
    return 'other' if character.isalnum() else 'mark'


def word_start(character):
    # What may stand before a value that begins with 'character' (see SCRIPT_LETTERS): no letter or digit of its script,
    # unless a percent-encoded character comes first; nothing is asked of a script written without spaces. Compared as the
    # characters stand, as WORD_START compares them.
    blocked = bound(character)
    return '' if blocked is None else '(?-i:(?:(?<!' + blocked + r')|(?<=%[0-9A-Fa-f]{2})|(?<=%25[0-9A-Fa-f]{2})))'


def word_end(character):
    # What may stand after a value that ends with 'character': no letter or digit of its script (see word_start).
    # Nothing is asked of a script written without spaces.
    blocked = bound(character)
    return '' if blocked is None else '(?-i:(?!' + blocked + '))'


def bound(character):
    # The characters that join a value at its edge 'character' into a longer word (word_start, word_end): the letters and
    # digits of its script, any letter or digit for a script not listed, an ASCII letter or digit for a mark; None for a
    # script written without spaces.
    group = script_of(character)
    if group == 'unspaced':
        return None
    if group == 'mark':
        return '[A-Za-z0-9]'
    if group == 'combining':
        return COMBINING_BOUND
    return '[' + SCRIPT_BOUNDS[group] + ']' if group in SCRIPT_BOUNDS else r'[^\W_]'


def folded(text):
    # A text as the expressions of this module compare it (fold, character by character): the key of a placeholder found by
    # a match, so that a match the expression makes always finds its placeholder (3.7, fifth check: 'ISMAIL' matched
    # 'İsmail' and was looked up as 'ismail' among values folded by str.casefold - 'i̇smail' - and kept; the copy was
    # refused).
    return ''.join(map(fold, text))


@functools.lru_cache(maxsize=None)
def fold(character):
    # A character as IGNORECASE compares it: its simple lower case (the one 're' takes, 'İ' -> 'i') and the least of the
    # characters 're' takes as the same besides ('ı' -> 'i', 'ſ' -> 's'), so that two characters the expression takes as
    # one stand in one branch of alternation()'s tree (3.7, fourth check of the export, R8). Kept once worked out: a copy
    # folds each character of every value and of every match (fifth check: half a million calls for 3000 computers).
    code = LOWER(ord(character))
    return chr(min((code,) + tuple(EXTRA_CASES.get(code, ()))))


def alternation(texts):
    # One expression that matches any of 'texts' as a whole word (WORD_START, WORD_END; case aside: it is compiled with
    # IGNORECASE), the longest of those that start alike first: the texts as a tree of their common starts, so that the
    # expression tries a place of a text once for the tree, not once per text. 3.7 (third check of the export, F9): one
    # alternative per value made the copy of a report with thousands of computers take seconds per text. A tree deeper than
    # DEPTH levels is cut there, the rest a plain alternation (fourth check, R6: re.compile ran out of recursion). The
    # bounds stand once, before and after the tree, and backtracking into the tree finds the longest value they allow.
    tree = tree_of(texts)
    body = branches(tree)
    # The first characters of the texts, before the bounds: a place no text begins at fails on one class, not on every
    # script's bound (3.7, fifth check of the export: the bounds of eleven scripts made a large copy twice as slow).
    firsts = '(?=[' + ''.join(re.escape(character) for character in sorted(tree) if character is not None) + '])'
    return firsts + WORD_START + '(?:' + body + ')' + WORD_END if body else ''


def tree_of(texts):
    # The texts as a tree of their common starts, character by character as IGNORECASE folds them (fold); a text ends where
    # a node holds None. What alternation() writes as one expression, with bounds, and the leak check without (leaks).
    tree = {}
    for text in dict.fromkeys(text for text in texts if text):
        node = tree
        for character in text:
            node = node.setdefault(fold(character), {})
        node[None] = {}
    return tree


def branches(node, depth=0):
    # The expression of the texts below one node of alternation()'s tree: each branch - a run of characters with no other
    # branch, then the branches below it - and, where a text ends at the node, nothing, tried last (the longest first).
    # Below DEPTH levels, the texts below the node as a plain alternation, longest first.
    if depth >= DEPTH:
        rests = sorted(rest for rest, _ in suffixes(node, None))
        return '(?:' + '|'.join(re.escape(rest) for rest in sorted(rests, key=len, reverse=True)) + ')'
    options = []
    for character, below in node.items():
        if character is None:
            continue
        run = character
        while len(below) == 1 and None not in below:
            ((character, below),) = below.items()
            run += character
        options.append(re.escape(run) + branches(below, depth + 1))
    if not options:
        return ''
    body = options[0] if len(options) == 1 and None not in node else '(?:' + '|'.join(options) + ')'
    return body + '?' if None in node else body


def suffixes(node, last):
    # The rests of the texts below a node of alternation()'s tree, each with its last character ('last' for a text that ends
    # at the node): what branches() writes as a plain alternation below DEPTH levels. Walked without recursion.
    found, stack = [], [(node, '', last)]
    while stack:
        here, rest, end = stack.pop()
        for character, below in here.items():
            if character is None:
                found.append((rest, end))
            else:
                stack.append((below, rest + character, character))
    return found


# How the tool writes a name that a system stored in a code page other than UTF-8, by the way it reads such bytes (3.7, fifth
# check of the archive search breakdown, X1): as UTF-8, with the bytes that are no UTF-8 as escapes ('Ren\\xe9',
# core.utils.readable: the name of a tar member, a file name or an argument of such a system); as cp437 (the name of a ZIP
# member without the UTF-8 flag - many programs write UTF-8 so); as cp1252 (an 8-bit string of an Outlook message). Under
# each, the code pages whose bytes are read so: Windows' ANSI and OEM pages and the pages of the same scripts elsewhere.
CODE_PAGES = {
    'utf-8': ('cp1250', 'cp1251', 'cp1252', 'cp1253', 'cp1254', 'cp1255', 'cp1256', 'cp1257', 'cp1258', 'cp874', 'cp437', 'cp850',
              'cp852', 'cp866', 'koi8_r', 'iso8859_2', 'iso8859_5', 'iso8859_7', 'mac_roman', 'cp932', 'euc_jp', 'gb18030', 'big5',
              'cp949'),
    'cp437': ('utf-8', 'cp850', 'cp852', 'cp737', 'cp775', 'cp855', 'cp857', 'cp862', 'cp864', 'cp866', 'cp869', 'cp720', 'cp932',
              'cp936', 'cp949', 'cp950'),
    'cp1252': ('utf-8', 'cp1250', 'cp1251', 'cp1253', 'cp1254', 'cp1255', 'cp1256', 'cp1257', 'cp1258', 'cp874', 'cp932', 'cp936',
               'cp949', 'cp950'),
}
# An escape of a byte as core.utils.readable writes it, and a run of text with at least one (escapes_undone).
ESCAPE = re.compile(r'\\x([0-9a-fA-F]{2})')


def misread_forms(value):
    # The forms in which the tool writes a value that a system stored in another code page (CODE_PAGES), each once and none
    # the value itself; none for a value of ASCII alone, which each of those pages stores as ASCII.
    if value.isascii():
        return []
    forms = []
    for reading, pages in CODE_PAGES.items():
        for page in pages:
            try:
                stored = value.encode(page)
            except UnicodeEncodeError:
                continue
            forms.append(stored.decode('utf-8', 'backslashreplace') if reading == 'utf-8' else stored.decode(reading, 'replace'))
    return [form for form in dict.fromkeys(forms) if form != value]


def escapes_undone(text):
    # The texts a text with byte escapes ('Ren\\xe9', core.utils.readable) stood for: its bytes - an escape its byte, any other
    # character its UTF-8 - read in each code page CODE_PAGES reads as UTF-8 (strictly; a page that cannot read them gives
    # none). What the leak check reads besides the text itself (3.7, fifth check, X1): it finds a value in such a form
    # without the replacement's own forms. [] for a text without such an escape.
    if not ESCAPE.search(text):
        return []
    stored, last = bytearray(), 0
    for match in ESCAPE.finditer(text):
        stored += text[last:match.start()].encode('utf-8') + bytes([int(match.group(1), 16)])
        last = match.end()
    stored += text[last:].encode('utf-8')
    found = []
    for page in CODE_PAGES['utf-8']:
        try:
            found.append(bytes(stored).decode(page))
        except UnicodeDecodeError:
            continue
    return [form for form in dict.fromkeys(found) if form != text]


def normalized_forms(text):
    # A text composed and with its compatibility characters made plain (NFC, NFKC: 'Rene\\u0301e' is 'Renée', 'Ｋｅｎｊｉ' is
    # 'Kenji'), each once and neither the text itself: what the leak check reads besides the text. [] for ASCII.
    if text.isascii():
        return []
    return [form for form in dict.fromkeys((unicodedata.normalize('NFC', text), unicodedata.normalize('NFKC', text))) if form != text]


def case_variants(value):
    # The value as written, and with its letters that are not ASCII in upper or lower case - every combination of up to four
    # of them, all upper and all lower beyond that: percent-encoded, such a letter's bytes differ by its case, which
    # IGNORECASE cannot see ('JOS%C3%89' is JOSÉ, 'Jos%C3%A9' José; 3.7, fifth check of the export: the copy was refused).
    # ASCII letters the expression matches in any case. Only the value itself for a value of ASCII alone.
    places = [index for index, character in enumerate(value) if not character.isascii() and character.lower() != character.upper()]
    if not places:
        return [value]
    variants = {value, value.upper(), value.lower()}
    if len(places) <= 4:
        for mask in range(2 ** len(places)):
            letters = list(value)
            for bit, index in enumerate(places):
                letters[index] = letters[index].upper() if mask >> bit & 1 else letters[index].lower()
            variants.add(''.join(letters))
    return [value] + sorted(variants - {value})


def written_forms(kind, value, encoded=True):
    # The forms a value may stand in: as found, percent-encoded (all, or all but the separators of a path; and twice, as an
    # address inside a parameter of another holds it), an e-mail address also as OneDrive names a personal site
    # (kim_lee_contoso_com), and as the tool writes it when a system stored it in another code page (misread_forms; 3.7,
    # fifth check of the archive search breakdown, X1: the name of a tar member stored in latin-1 kept the account).
    # The percent-encoded forms are for the evidence guard and the count of names kept (value_masks, common_left); the
    # replacement reads encoded text decoded (encoded_replaced), with the bounds of the decoded name ('encoded' False).
    forms = [value] + [form for variant in (case_variants(value) if encoded else ())
                       for form in (quote(variant, safe=''), quote(variant, safe='/:\\'), quote(quote(variant, safe=''), safe=''))]
    forms += misread_forms(value)
    # Composed and decomposed - macOS names files decomposed ('Rene\\u0301', Renée) - and a name's fullwidth letters, as East
    # Asian text writes Latin ones ('Ｋｅｎｊｉの写真.jpg'): 3.7, fifth check of the export.
    forms += [unicodedata.normalize('NFC', value), unicodedata.normalize('NFD', value)]
    if kind in NAME_KINDS + ('given',) and any(character.isascii() and character.isalnum() for character in value):
        forms.append(''.join(chr(ord(character) + 0xFEE0) if '!' <= character <= '~' else '\u3000' if character == ' ' else character
                             for character in value))
    if kind == 'email':
        forms.append(re.sub(r'[@.]', '_', value))
    return list(dict.fromkeys(form for form in forms if form))


def table(kinds, common=frozenset(), forced=frozenset()):
    # What replace_text() needs: each value's placeholder by (kind, value folded), each distinctive value's placeholder by
    # each of its written forms folded, and one expression that finds them all in one pass - and the placeholders, which it
    # leaves as they are, so that no placeholder is replaced again. A form may follow a percent-encoded character. A name of
    # 'common' (common_names) is not replaced wherever it stands (3.7, SK1): the table holds, besides, an expression for
    # an account after its computer or domain ('after_host') and one for an account in the fields of a mail ('person'). A
    # value of 'forced' - one the examiner gave with --also - is replaced wherever it stands, however short (3.7, third check
    # of the export, W1: a short name given so was replaced less than before).
    places, anywhere, wide, person, everywhere = {}, {}, [], [], set()
    for kind, values in kinds.items():
        for number, value in enumerate(values, 1):
            pair = (kind, value.casefold())
            places[pair] = f'<{kind}-{number}>'
            forms = [(form, f'<{kind}-{number}>') for form in written_forms(kind, value)]
            if pair in forced or (distinctive(kind, value) and pair not in common):
                wide += [(form, f'<{kind}-{number}>') for form in written_forms(kind, value, encoded=False)]
                everywhere.add(pair)
            elif pair in common and kind == 'user':
                # Only an account names the person a mail names (3.7, third check of the export, F8: a computer or an
                # examiner named 'Home' or 'Analyst' was replaced in a subject, where it is a plain word).
                person += forms
    wide.sort(key=lambda pair: -len(pair[0]))
    for value, placeholder in wide:
        anywhere.setdefault(folded(value), placeholder)
    body = alternation(value for value, _ in wide)
    # Two groups always, the second matching nothing when no value is replaced wherever it stands (only short names, or
    # names that are common words): the leak check reads the second group of every match, a placeholder's too (3.7, SK1).
    pattern = re.compile('(' + PLACEHOLDER.pattern + ')' + ('|(' + body + ')' if body else r'|((?!x)x)'), re.IGNORECASE)
    person.sort(key=lambda pair: -len(pair[0]))
    people = {folded(value): placeholder for value, placeholder in reversed(person)}
    # A name that a separator follows is a folder of a path a mail field holds ('...\\Microsoft\\Windows\\INetCache\\...'), not
    # the person's (F8): the profile folder of the path is replaced by its own rule.
    person_pattern = re.compile('(' + PLACEHOLDER.pattern + ')|(' + alternation(value for value, _ in person)
                                + r')(?![\\/]|%5[cC]|%2[fF])', re.IGNORECASE) if person else None
    # An account after its computer: the computer's placeholder (a computer replaced wherever it stands already), or a
    # computer that is not (a common word, a short name) or a domain that names no computer - not one right after a
    # separator, which is a folder ('D:\\Backup\\Admin'), but a placeholder after the two backslashes of a share; one to
    # four backslashes, or %5C, between them. 3.7 (third check of the export, F9): only one or two backslashes were read, a
    # folder named like the computer was taken for it, a match on '<user-1>\\folder' hid the computer and name after it, and
    # every computer of the report made the expression slow. The fourth check (R2): any colon kept the computer out, and the
    # account of '/user:PC-7\\name' (runas, net use, cmdkey) was missed; only a drive's colon does ('D:Backup\\Admin').
    hosts = [re.escape(value) for value in kinds.get('host') or [] if ('host', value.casefold()) not in everywhere]
    hosts += [re.escape(name) for name in GENERIC_DOMAINS]
    # A drive's colon is one no '/' or '-' comes before: '/u:' and '-u:' are options (net use, runas), and the account after
    # them is replaced (3.7, fifth check of the export: '/u:' was taken for the drive U:).
    after_host = re.compile(r'(?i)(?:(?:(?<![\\/])(?<!(?<![/-])\b[A-Za-z]:)|(?<=\\\\))(<host-\d+>)|(?<![^\W_])(?<![\\/])(?<!(?<![/-])\b[A-Za-z]:)('
                            + '|'.join(sorted(hosts, key=len, reverse=True)) + r'))(\\{1,4}|%5[cC])(<user-\d+>|[^\\/\s"\'<>,;:()|%]+)')
    return {'places': places, 'anywhere': anywhere, 'pattern': pattern, 'people': people, 'person': person_pattern,
            'after_host': after_host, 'derived': None, 'turned': {}}


def wide_placeholder(match, lookup):
    # The replacement of one match of the table's expression: a placeholder stays; a value gives its placeholder
    # (found as Windows compares names, case-insensitively).
    if match.group(1):
        return match.group(1)
    found = match.group(2)
    return lookup['anywhere'].get(folded(found), found)


def person_placeholder(match, lookup):
    # The replacement of a name that is also a common word in a field of a mail: its placeholder; a placeholder stays.
    # Only PERSON_FIELDS are read so (redact_value).
    if match.group(1):
        return match.group(1)
    return lookup['people'].get(folded(match.group(2)), match.group(2))


def profile_placeholder(match, lookup):
    # The replacement of one profile folder: its name by the user's placeholder, the trailing full stop (the end of a
    # sentence) kept; Windows' own folders stay.
    name = match.group(2)
    stem = name.rstrip('.')
    place = lookup['places'].get(('user', stem.strip().casefold()))
    return match.group(1) + (place + name[len(stem):] if place else name)


def account_placeholder(match, lookup):
    # The replacement of an account after its computer or domain in a text (<host-1>\\name, PC-7\\name, AzureAD\\name): the
    # computer by its placeholder where it is one found, and the name by the user's placeholder, a trailing full stop (the
    # end of a sentence) kept (3.7, SK1). Only an account found in the report - or its placeholder, the account replaced
    # already - makes the match one: a computer named like a folder ('Office') before any other word stays - 'Microsoft
    # Office\\root' is a program's folder (the mutation check of that rule found it replaced there).
    host, name = match.group(1) or match.group(2), match.group(4)
    stem = name if name.startswith('<') else name.rstrip('.')
    place = name if name.startswith('<') else lookup['places'].get(('user', stem.casefold()))
    if not place:
        return match.group(0)
    return lookup['places'].get(('host', host.casefold()), host) + match.group(3) + place + name[len(stem):]


def host_placeholder(match, lookup):
    # The replacement of the computer of a UNC path or a MountPoints2 key by its placeholder, where it is a computer found:
    # one that is also a common word is replaced there only (3.7, check of the SK1 change, V3).
    host = match.group(1)
    start, end = match.start(1) - match.start(0), match.end(1) - match.start(0)
    return match.group(0)[:start] + lookup['places'].get(('host', host.casefold()), host) + match.group(0)[end:]


def query_placeholder(match, lookup):
    # The replacement of one web-address parameter: its value by the token's placeholder when it is one to replace; a value
    # that is a web address keeps its address and has its own parameters replaced.
    value = match.group(3)
    if re.match(r'(?i)(?:https?|file)(?::|%3A)', value):
        return match.group(1) + QUERY.sub(lambda inner: query_placeholder(inner, lookup), value)
    return match.group(1) + lookup['places'].get(('token', unquote(value).casefold()), value)


# A run of percent-escapes (decoded_view).
PERCENT_RUN = re.compile(r'(?:%[0-9A-Fa-f]{2})+')


def decoded_view(text):
    # The text with its percent-escapes decoded as UTF-8, and for each character of the result the span of the text it stands
    # for: ('José', [(0, 1), (1, 2), (2, 3), (3, 9)]) for 'Jos%C3%A9'. An escape that is no part of a UTF-8 character stays
    # as it is. None when the text holds no escape.
    if '%' not in text:
        return None
    view, spans, last = [], [], 0
    for run in PERCENT_RUN.finditer(text):
        view.extend(text[last:run.start()])
        spans.extend((place, place + 1) for place in range(last, run.start()))
        stored, position, index = bytes.fromhex(run.group().replace('%', '')), run.start(), 0
        while index < len(stored):
            character, size = None, 1
            for length in (1, 2, 3, 4):
                try:
                    character, size = stored[index:index + length].decode('utf-8'), length
                    break
                except UnicodeDecodeError:
                    continue
            if character is None:
                view.extend(text[position:position + 3])
                spans.extend((place, place + 1) for place in range(position, position + 3))
            else:
                view.append(character)
                spans.append((position, position + 3 * size))
            index += size
            position += 3 * size
        last = run.end()
    if not last:
        return None
    view.extend(text[last:])
    spans.extend((place, place + 1) for place in range(last, len(text)))
    return ''.join(view), spans


def full_view(text):
    # decoded_view, once and twice (an address inside a parameter of another is encoded twice), the spans of the second
    # decoding given in the text's own places; None when the text holds no escape.
    mapped = decoded_view(text)
    if mapped is None:
        return None
    view, spans = mapped
    again = decoded_view(view)
    if again is not None:
        view, spans = again[0], [(spans[start][0], spans[end - 1][1]) for start, end in again[1]]
    return view, spans


def values_replaced(text, lookup):
    # A text with every value replaced that the table's expression finds in it (wide_placeholder). A text that holds
    # percent-escapes is matched decoded - once and twice (decoded_view) - with the bounds of the decoded name, and the part
    # of the text a match stands for, escapes and all, becomes its placeholder. 3.7 (fifth check of the export, F2): an
    # encoded form was bounded by its own '%' and hexadecimal digits - an encoded name beside 'CV' or '2024' was not
    # replaced and the copy was refused, and an encoded 'Иван' was replaced inside an encoded 'Ивановы'; F4: a letter that
    # is no ASCII has other bytes in another case.
    mapped = full_view(text)
    if mapped is None:
        return lookup['pattern'].sub(lambda match: wide_placeholder(match, lookup), text)
    view, spans = mapped
    pieces, last = [], 0
    for match in lookup['pattern'].finditer(view):
        if match.group(2):
            start, end = spans[match.start(2)][0], spans[match.end(2) - 1][1]
            pieces += [text[last:start], wide_placeholder(match, lookup)]
            last = end
    return ''.join(pieces) + text[last:]


def replace_text(text, lookup):
    # One text with its values replaced: the values of web-address parameters where they stand, every distinctive value in
    # every written form (in one pass that leaves placeholders as they are), then account folders after \\Users\\ or /home/
    # (a short name is replaced only there; a longer one is replaced already, whole: 'John Smith' at the end of a path), the
    # computers of UNC paths and MountPoints2 keys, and an account after its computer or domain (<host-1>\\name; 3.7, SK1: a
    # name that is a common word is replaced only so, and in the fields of a mail) - and last the texts of a mail's fields
    # that hold such a name, wherever the tool repeats them (mail_values; 3.7, third check of the export, F5).
    text = QUERY.sub(lambda m: query_placeholder(m, lookup), text)
    text = values_replaced(text, lookup)
    text = PROFILE.sub(lambda m: profile_placeholder(m, lookup), text)
    text = MOUNT.sub(lambda m: host_placeholder(m, lookup), UNC.sub(lambda m: host_placeholder(m, lookup), text))
    text = lookup['after_host'].sub(lambda m: account_placeholder(m, lookup), text)
    if lookup.get('derived') is not None:
        text = lookup['derived'].sub(lambda m: lookup['turned'].get(folded(m.group(0)), m.group(0)), text)
    return text


def field_text(key, text, lookup):
    # The text of a field that holds an account, a computer, a case field or a device as a whole, that value replaced
    # by its placeholder (an account as 'DOMAIN\\name', part by part); the text unchanged for any other field.
    kind = field_kind(key, text)
    parts = account_parts(text) if kind == 'user' else None
    if parts:
        return '\\'.join(lookup['places'].get((part_kind, part.casefold()), part)
                         for part_kind, part in zip(('host', 'user'), parts))
    if kind and (kind, text.strip().casefold()) in lookup['places']:
        return lookup['places'][(kind, text.strip().casefold())]
    return text


def mail_field(name, mail=False):
    # Whether a key names a field of a mail (PERSON_FIELDS) - or, under one ('mail'), a text of an object that may name
    # the person (PERSON_TEXTS: an attachment's name, not its content type): the person rule reads the texts it holds.
    # Keys that are no text name none.
    return isinstance(name, str) and (name.casefold() in PERSON_FIELDS or (mail and name.casefold() in PERSON_TEXTS))


def person_text(text, lookup):
    # A text of a mail's field with an account that is a common word or a short name replaced where it stands as a word
    # (the table's 'person' expression), not as a folder of a path; the text unchanged when there is no such account.
    if lookup.get('person') is None:
        return text
    return lookup['person'].sub(lambda m: person_placeholder(m, lookup), text)


def redact_value(value, lookup, key=None, mail=False):
    # A copy of a report (or of a part of it) with every text replaced (field_text, then replace_text); keys,
    # numbers, booleans and None are kept as they are.
    # A key that is an identifier made from the evidence (not a PLAIN_KEY) is replaced like a text; the order of the keys is
    # kept, which changed_evidence relies on. In the fields of a mail (PERSON_FIELDS) and under one ('mail': the items of a
    # list, and of an object the texts that may name the person - its name, file name, title: PERSON_TEXTS), an account that
    # is also a common word or a short name is replaced wherever it stands as a word (3.7, check of the SK1 change, V1;
    # third check, F5: an object under such a field kept it).
    if isinstance(value, dict):
        return {(name if not isinstance(name, str) or PLAIN_KEY.fullmatch(name) else replace_text(name, lookup)):
                redact_value(item, lookup, name, mail_field(name, mail)) for name, item in value.items()}
    if isinstance(value, list):
        return [redact_value(item, lookup, None, mail) for item in value]
    if isinstance(value, str):
        text = replace_text(field_text(key, value, lookup), lookup)
        return person_text(text, lookup) if mail else text
    return value


def mail_texts(value, mail=False):
    # Every text of a report in a field of a mail or under one (PERSON_FIELDS, and of an object under one its PERSON_TEXTS),
    # depth first: the texts that the person rule reads in redact_value(), and that mail_values() reads whole.
    if isinstance(value, dict):
        for name, item in value.items():
            yield from mail_texts(item, mail_field(name, mail))
    elif isinstance(value, list):
        for item in value:
            yield from mail_texts(item, mail)
    elif isinstance(value, str) and mail:
        yield value


def outside_placeholders(text, function):
    # A text with 'function' applied to each of its parts outside the placeholders, the placeholders kept as they stand:
    # the percent-encoded forms of a text the copy holds with placeholders inside.
    parts = PLACEHOLDER.split(text)
    marks = PLACEHOLDER.findall(text)
    return ''.join(function(part) + (marks[index] if index < len(marks) else '') for index, part in enumerate(parts))


def mail_values(report, lookup):
    # The texts of a mail's fields that hold an account replaced only where it stands so (common_names: a common word, a short
    # name), as the copy holds them otherwise (replace_text), each with its written forms and with that account replaced
    # (person_text): the tool repeats a mail's subject, sender and attachment names in its statements, its events, the
    # names and paths of the files saved from it, where the account would stand beside its own placeholder and name it
    # (3.7, third check of the export, F5). Not a text of one word or placeholder ('Mark.'), one made of Windows' own names
    # alone ('Windows Defender') or one inside a sentence of the tool: replaced wherever it stands, it would change them. The
    # tool's sentences are one text, NUL between them, read once per mail text (3.7, fourth check of the export, R7: one
    # test per sentence took 13 s for 5000 mails).
    # {form folded: its replacement} and the expression that finds the forms; None when there is no such text.
    turned = {}
    if lookup.get('person') is None:
        return None, turned
    sentences = '\0'.join(tool_sentences())
    for text in dict.fromkeys(mail_texts(report)):
        before = replace_text(text, lookup)
        after = person_text(before, lookup)
        if after == before:
            continue
        bare = PLACEHOLDER.sub(' ', before)
        words = [word.casefold() for word in WORD.findall(bare)]
        if len(re.findall(r'[^\W_]+', bare)) + len(PLACEHOLDER.findall(before)) < 2 or all(word in WINDOWS_WORDS for word in words) \
                or before.casefold() in sentences:
            continue
        for encode in (lambda part: part, lambda part: quote(part, safe=''), lambda part: quote(part, safe='/:\\')):
            form = outside_placeholders(before, encode)
            turned.setdefault(folded(form), outside_placeholders(after, encode))
    if not turned:
        return None, turned
    body = alternation(turned)
    return re.compile('(?:' + body + ')', re.IGNORECASE), turned


def file_name(path):
    # The last part of a path written on any system (C:\\x\\y.dd or /x/y.dd -> y.dd).
    # Used for the paths of the examiner's own machine, whose folders the copy does not keep.
    return re.split(r'[\\/]', str(path))[-1]


def prepared(report):
    # A copy of a report without what describes the examiner's own machine: the folders of the image and of the
    # supplied logs and mailboxes, the command line, the working folder, the interpreter's folder, the machine's and
    # the account's names (cut to file names, or removed); and without the free text of an E01 header (3.7, G11).
    # What is left describes the evidence.
    original = copy.deepcopy(report)
    if original.get('image'):
        original['image'] = file_name(original['image'])
    audit = original.get('audit') or {}
    if audit.get('command'):
        audit['command'] = {'argv': ['<command line removed>'], 'executable': '<removed>', 'working_directory': '<removed>'}
    if (audit.get('evidence') or {}).get('image_path'):
        audit['evidence']['image_path'] = file_name(audit['evidence']['image_path'])
    if audit.get('work_directory'):
        audit['work_directory'] = '<removed>'
    if isinstance(audit.get('host'), dict):
        audit['host'] = {key: ('<removed>' if key in ('hostname', 'os_account') else value) for key, value in audit['host'].items()}
    if (audit.get('installation') or {}).get('python'):
        audit['installation']['python'] = file_name(audit['installation']['python'])
    configuration = audit.get('configuration') or {}
    for key in ('external_sysmon_evtx', 'external_mailboxes', 'external_evtx'):
        if isinstance(configuration.get(key), str):
            configuration[key] = file_name(configuration[key])
        elif isinstance(configuration.get(key), list):
            configuration[key] = [file_name(item) if isinstance(item, str) else item for item in configuration[key]]
    acquisition = (original.get('evidence') or {}).get('acquisition')
    if isinstance(acquisition, dict):
        for key in FREE_TEXT:
            if acquisition.get(key):
                acquisition[key] = '<removed>'
    return original


def redaction(report, also=(), addresses=False, strict=False):
    # The redacted copy of a report, with what was replaced said by kind and count (never by value), and the findings
    # digest of the original. Returns (the copy, the values replaced by kind, the rule: {'common': the names replaced only
    # where they were found - common_names, 'forced': the values given with --also that the report holds, 'derived': the
    # mail's texts replaced wherever they stand - mail_values}), the last two for leaks() and changed_evidence(), never
    # written. A name that is also a common word, or short, and still stands elsewhere as a word is counted in the copy's
    # 'kept_as_words' and said in its note (3.7, SK1). A value given with --also that the report holds - a name, an address,
    # any value found - is that value: it keeps its placeholder and is replaced wherever it stands, however short (check of
    # the SK1 change, V5: a name got a placeholder of its own beside its own; third check, F12 and W1: an address so given was
    # counted twice, and a short name was replaced less than without --also).
    # A report's texts as the reports hold them (core.utils.readable_value): one whose JSON holds an unpaired surrogate (an
    # escape such as '\\udce9', written by a build before 3.7's fifth check) is redacted as the reports of this build hold it,
    # not refused with an error (fifth check, X3).
    report = readable_value(report)
    original = prepared(report)
    kinds = found_values(original, also, addresses, strict)
    given = {value.strip().casefold() for value in also}
    found = {(kind, value.casefold()) for kind, values in kinds.items() if kind != 'given' for value in values}
    forced = frozenset(pair for pair in found if pair[1] in given)
    if kinds.get('given'):
        kinds['given'] = [value for value in kinds['given'] if value.casefold() not in {value for _, value in found}]
        if not kinds['given']:
            del kinds['given']
    common = frozenset(pair for pair in common_names(original, kinds) if pair not in forced)
    lookup = table(kinds, common, forced)
    lookup['derived'], lookup['turned'] = mail_values(original, lookup)
    redacted = redact_value(original, lookup)
    kept = common_left(redacted, kinds, common)
    if 'findings_sha256' in redacted:
        redacted['findings_sha256'] = None
    redacted['redaction'] = {
        'redacted': True,
        'replaced': {kind: len(values) for kind, values in kinds.items()},
        'original_findings_sha256': report.get('findings_sha256'),
        'note': ('A redacted copy for demonstration, not the evidence record. Replaced by placeholders of their kind, in the '
                 'forms recognised (as written, percent-encoded, and a name stored in another code page as the tool writes '
                 'it: its bytes that are no UTF-8 as escapes, or read as cp437 or cp1252): account folders in paths and profile '
                 'fields, the values '
                 'of account, computer and case fields, computers of UNC paths and MountPoints2 keys, e-mail addresses, SIDs '
                 '(S-1-5-21, S-1-12-1), Outlook ids, the values of web-address parameters of eight or more characters and of '
                 'token parameters - the same value by the same placeholder - and each of them wherever else it stands as a '
                 'whole word, except a name that is also a common word (of the tool\'s sentences, of Windows\' own names, an '
                 'account Windows or a computer maker creates) or shorter than three characters: that only where it was found, '
                 'after its computer and, an account, in the fields of a mail and the texts that repeat them; and a name of '
                 'digits alone only where it was found. The free text of an E01 header is left out. A name inside a file name, '
                 'a subject or a sentence is replaced only where it stands as a whole word. Hashes, record numbers, offsets and '
                 'times are unchanged. The original report is the record; original_findings_sha256 names it, and the copy '
                 'gives no findings digest of its own.')}
    given = len(forced) + len(kinds.get('given') or [])
    if given:
        # What the examiner gave with --also is replaced wherever it stands - a value the report holds, and one it does not
        # find otherwise ('given') - the tool's sentences and Windows' own names included: the note says so (3.7, fourth
        # check of the export, R9: it said such a name was replaced only where it was found; fifth check, F9: a value given
        # that the report holds as no found value was not counted).
        redacted['redaction']['given_replaced_everywhere'] = given
        redacted['redaction']['note'] += (f' {given} value(s) were given to be replaced wherever they stand (also), and were - '
                                          "also inside the tool's sentences and Windows' own names.")
    if kept:
        redacted['redaction']['kept_as_words'] = len(kept)
        redacted['redaction']['note'] += (f' {len(kept)} name(s) that are also common words or short still stand elsewhere in '
                                          "this copy as a word - in the tool's sentences and Windows' own names, and perhaps "
                                          'in a file name or a path of the person: read the copy before you show it, or have '
                                          'such a name replaced wherever it stands (also).')
    return redacted, kinds, {'common': common, 'forced': forced, 'derived': lookup['turned']}


def redact_report(report, also=(), addresses=False, strict=False):
    # The redacted copy of a report and the values replaced by kind (redaction(), without the names replaced only where
    # they were found): what the tests and the leak check read.
    redacted, kinds, _ = redaction(report, also, addresses, strict)
    return redacted, kinds


def leaks(redacted, kinds, addresses=False, strict=False, common=frozenset(), forced=frozenset(), derived=None):
    # The values still in a redacted copy that should not be, looked for in every text and identifier as written and
    # percent-decoded (3.7, G13: a check with the replacement's own expressions could not see what it missed): a found
    # value as a whole word, a long found value anywhere, a value of a kind this module finds by its form or place (an
    # address, a SID, an Outlook id, an account folder, a parameter value, a UNC computer) that is no placeholder, a field
    # still holding its found value, a number of the copy that is a value it replaced (one given with --also), and a text of
    # a mail's field that the copy replaces wherever it stands ('derived', mail_values).
    # What a test and the command check before anything is written; [] when there is none.
    # The 'redaction' block is the tool's own text (counts by kind, the note) and holds no value of the evidence. An account
    # name of 'common' is looked for where it is replaced (profile folders, fields), not as a word: common_left() does that;
    # a value given with --also ('forced') wherever it stands, however short.
    left = []
    lookup = table(kinds, common, forced)
    body = {name: item for name, item in redacted.items() if name != 'redaction'}
    if derived:
        repeated = re.compile('(?:' + alternation(derived) + ')', re.IGNORECASE)
        left += [match.group(0) for text in list(keys_of(body)) + [text for _, text in strings(body)]
                 for match in repeated.finditer(text)]
    values = {value.casefold() for found in kinds.values() for value in found}
    # Values that are no word are looked for anywhere, also inside other text: those found by their form, and tokens.
    long_values = [value.casefold() for kind, found in kinds.items() for value in found if len(value) >= LONG_VALUE
                   and (kind in ('email', 'sid', 'outlook-id', 'guid') or (kind == 'token' and token_like(value)))]
    # Those of ASCII alone in one expression without bounds (tree_of), read once per text; the others by str.casefold, as
    # IGNORECASE does not fold 'ß' as 'ss' (3.7, fifth check of the export: a test of every value in every text took 28 s
    # for 10,000 mails).
    anywhere = re.compile('(?:' + branches(tree_of(value for value in long_values if value.isascii())) + ')', re.IGNORECASE) \
        if any(value.isascii() for value in long_values) else None
    long_values = [value for value in long_values if not value.isascii()]
    texts = [(None, text) for text in keys_of(body)] + list(strings(body))
    # A found value that is not ASCII alone may stand in a text as byte escapes ('Ren\\xe9', core.utils.readable): the
    # text with its escapes undone in each code page is read for the found values too (escapes_undone; 3.7, fifth check of
    # the archive search breakdown, X1) - for them alone, which are all such a form can newly show, and only when there is
    # one (an ASCII value stands in the text as written).
    undo = any(not value.isascii() for found in kinds.values() for value in found)
    for key, text in texts:
        for form in escapes_undone(text) if undo else ():
            left.extend(match.group(2) for match in lookup['pattern'].finditer(form) if match.group(2))
        # And composed and with its compatibility forms made plain (NFC, NFKC: a decomposed or a fullwidth name), apart from
        # the replacement's own forms (fifth check of the export).
        for form in normalized_forms(text):
            left.extend(match.group(2) for match in lookup['pattern'].finditer(form) if match.group(2))
        # The values as the replacement reads them: a text that holds escapes decoded (full_view), with the bounds of the
        # decoded name - read as it stands, a value after an escape was taken for a word ('xéKim' as 'x%C3%A9Kim'; 3.7, fifth
        # check of the export, F2).
        view = full_view(text)
        words = view[0] if view is not None else text
        left.extend(match.group(2) for match in lookup['pattern'].finditer(words) if match.group(2))
        for form in decoded(text):
            folded = form.casefold()
            if anywhere is not None:
                left.extend(match.group(0).casefold() for match in anywhere.finditer(form))
            left.extend(value for value in long_values if value in folded)
            left.extend(name for name in profile_names(form) if usable(name))
            left.extend(value for _, value in query_values(form))
            left.extend(host for pattern in (UNC, MOUNT) for host in pattern.findall(form) if usable(host))
            left.extend(match for _, pattern in PATTERNS for match in pattern.findall(form))
            if addresses:
                left.extend(ADDRESS.findall(form))
            if strict:
                left.extend(GUID.findall(form))
        kind = field_kind(key, text)
        parts = account_parts(text) if kind == 'user' else None
        for part_kind, part in (zip(('host', 'user'), parts) if parts else [(kind, text.strip())]):
            if part_kind and (part_kind, part.casefold()) in lookup['places']:
                left.append(part)
    left.extend(str(number) for number in numbers_of(body) if str(number).casefold() in values)
    return sorted(set(left), key=str.casefold)


def found_spans(text, addresses=False, strict=False):
    # The places of a text where this module finds a value by its form or its place - an address, a SID, an id, an account
    # folder, a parameter value, a UNC computer (and IP addresses and GUIDs when it replaces them) - and its placeholders:
    # the numbers inside them are those values', not evidence values (a SID's RID, the digits of a token).
    spans = [match.span(2) for match in PROFILE.finditer(text)] + [match.span(3) for match in QUERY.finditer(text)]
    spans += [match.span(1) for pattern in (UNC, MOUNT) for match in pattern.finditer(text)]
    spans += [match.span() for _, pattern in PATTERNS for match in pattern.finditer(text)]
    spans += [match.span() for match in PLACEHOLDER.finditer(text)]
    if addresses:
        spans += [match.span() for match in ADDRESS.finditer(text)]
    if strict:
        spans += [match.span() for match in GUID.finditer(text)]
    return spans


def evidence_tokens(text, addresses=False, strict=False, masks=None):
    # The hashes and numbers of a text (a time is its numbers) outside the places of found_spans, and outside 'masks' (the
    # found values that are not digits alone: a device instance id in a registry key), sorted: what a copy must keep of the
    # text (3.7, check of the export, G12: a record number inside an identifier changed unseen). A found value of digits
    # alone is not masked where it stands elsewhere: it may be a record number there.
    spans = found_spans(text, addresses, strict) + ([match.span() for match in masks.finditer(text)] if masks else [])
    masked = list(text)
    for start, end in spans:
        masked[start:end] = ' ' * (end - start)
    return sorted(TOKENS.findall(''.join(masked)))


def value_masks(original, addresses=False, strict=False):
    # The expression that finds, in a text, the values this module finds in a report that are not digits alone (nor a
    # hexadecimal number), in every written form: evidence_tokens leaves the numbers inside them out. None when there is none.
    values = [(kind, value) for kind, found in found_values(original, (), addresses, strict).items() for value in found
              if not re.fullmatch(r'[0-9a-fA-F]+', value)]
    plain = [form for kind, value in values for form in written_forms(kind, value, encoded=False)]
    # Percent-encoded forms wherever they stand: the bounds of a form's own '%' and hexadecimal digits are not those of the
    # name, which the replacement reads decoded (values_replaced; 3.7, fifth check of the export, F2).
    encoded = [form for kind, value in values for form in written_forms(kind, value) if '%' in form]
    if not plain and not encoded:
        return None
    body = '|'.join(part for part in (alternation(plain), branches(tree_of(encoded)) if encoded else '') if part)
    return re.compile('(?:' + body + ')', re.IGNORECASE)


def changed_evidence(original, redacted, strict=False, addresses=False):
    # The places (paths of keys and positions, which hold no value) where a copy changed a hash, a record number, an
    # offset or a time of the (prepared) report - in a field of its own, inside a text, or inside an identifier used as a
    # key; [] when it changed none. A field that holds an account, a computer or a case field (with --strict a device) is
    # meant to change; the copy gives no findings digest of its own. The copy's own 'redaction' block is no part of the
    # report; a key that is an identifier is named by its position, so that a message about it repeats no evidence value.
    if isinstance(redacted, dict):
        redacted = {name: item for name, item in redacted.items() if name != 'redaction'}
    masks = value_masks(original, addresses, strict)
    changed, stack = [], [(original, redacted, '', None)]
    while stack:
        before, after, path, key = stack.pop()
        kind = field_kind(key, before if isinstance(before, str) else None)
        if path == '/findings_sha256' or kind in ('user', 'host', 'case') or (strict and kind == 'device'):
            continue
        if isinstance(before, dict) and isinstance(after, dict) and len(before) == len(after):
            # By position: a key that is an identifier is redacted too, and the copy keeps the order of the keys.
            for position, ((name, item), (theirs_name, theirs)) in enumerate(zip(before.items(), after.items())):
                place = f"{path}/{name if PLAIN_KEY.fullmatch(str(name)) else '#' + str(position)}"
                if isinstance(name, str) and isinstance(theirs_name, str) and \
                        evidence_tokens(name, addresses, strict, masks) != evidence_tokens(theirs_name, addresses, strict, masks):
                    changed.append(place + ' (key)')
                stack.append((item, theirs, place, name))
        elif isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
            stack.extend((item, after[index], f'{path}[{index}]', None) for index, item in enumerate(before))
        elif isinstance(before, str):
            if not isinstance(after, str) or evidence_tokens(before, addresses, strict, masks) != evidence_tokens(after, addresses, strict, masks):
                changed.append(path)
        elif isinstance(before, (dict, list)) or before != after:
            # Another type, another number of keys or items, or another number: the copy no longer has the report's shape.
            changed.append(path)
    return sorted(changed)


def main(argv=None):
    # Read a report and write its redacted copy (report.json, report.html, timeline.csv) into a new folder.
    # Nothing is written while a found value is still in the copy where it replaces it, or when the copy would change an
    # evidence value.
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('report', help='a report.json written by OriginTrace')
    parser.add_argument('out', help='a NEW folder for the redacted copy')
    parser.add_argument('--also', action='append', default=[], metavar='VALUE',
                        help='a further value to replace wherever it stands (repeatable); a name the report holds that is '
                             'also a common word is then replaced wherever it stands too')
    parser.add_argument('--addresses', action='store_true', help='replace IP addresses too')
    parser.add_argument('--strict', action='store_true',
                        help='replace volume serials, GUIDs (partitions, volumes, Sysmon processes) and device instance ids too')
    args = parser.parse_args(argv)
    out = Path(args.out)
    if out.exists():
        parser.error('the folder for the redacted copy must not exist yet')
    report = json.loads(Path(args.report).read_text(encoding='utf-8'))
    block, why = write_copy(report, out, args.also, args.addresses, args.strict, make_folder=True)
    if why:
        print(f'NOT WRITTEN: {why}', file=sys.stderr)
        return 1
    replaced = ', '.join(f'{count} {kind}' for kind, count in block['replaced'].items()) or 'nothing'
    print(f'Redacted copy written to {out} (replaced: {replaced}). It is not the evidence record.')
    if block.get('kept_as_words'):
        print(f"{block['kept_as_words']} name(s) that are also common words or short were replaced only where they were found "
              'and still stand elsewhere as a word: read the copy, or give them with --also to replace them wherever they stand.')
    return 0



def write_copy(report, folder, also=(), addresses=False, strict=False, prefix='', make_folder=False, replace=False):
    # Write the redacted copy of a report into a folder: {prefix}report.json, {prefix}report.html and {prefix}timeline.csv,
    # none of which may exist yet - or, with 'replace', in place of an earlier copy, the three files written in full under
    # other names first and only then put in place, so that a copy that is refused or fails leaves the earlier one whole.
    # Returns (the copy's 'redaction' block, None), or (None, why) when nothing was written: the report is no trace report
    # or a redacted copy already, a found value is still in the copy where it replaces it, or the copy would change a hash,
    # a record number, an offset or a time. The command (main) and the front end (gui.server, 3.7) write it the same way. A
    # name that is also a common word, or short, is kept where it stands elsewhere as a word, and the copy says so (3.7,
    # check of the SK1 change, V6: refusing such a copy until the examiner asked to keep the name made that request
    # routine). 3.7 (third check of the export, F6): the front end advised making the copy again with such a name under
    # 'also replace', and refused to; F11: a report with a 'redaction' that is no redacted copy's was refused as a change of
    # evidence values at no place.
    # The report's texts as the reports hold them (core.utils.readable_value; 3.7, fifth check of the archive search
    # breakdown, X3: a report holding an unpaired surrogate ended the command with a traceback).
    report = readable_value(report)
    block = report.get('redaction')
    if isinstance(block, dict) and block.get('redacted'):
        # A copy's placeholders and note are no evidence to redact again, and its shape is not a report's (3.7).
        return None, 'this is a redacted copy already: make the copy from the original report'
    if not isinstance(report.get('volumes'), list) or 'redaction' in report:
        return None, 'this is no report of a trace (main.py writes one: it lists the volumes with their results)'
    redacted, kinds, rule = redaction(report, also, addresses, strict)
    left = leaks(redacted, kinds, addresses, strict, rule['common'], rule['forced'], rule['derived'])
    if left:
        return None, f'{len(left)} value(s) are still in the copy'
    changed = changed_evidence(prepared(report), redacted, strict, addresses)
    if changed:
        return None, (f'the copy would change {len(changed)} hash, record number or time value(s), at '
                      + ', '.join(changed[:5]) + (' ...' if len(changed) > 5 else ''))
    from core.export import write_timeline_csv
    from html_report import render
    folder = Path(folder)
    if make_folder:
        folder.mkdir(parents=True)
    names = [folder / f'{prefix}{name}' for name in ('report.json', 'report.html', 'timeline.csv')]
    if not replace and any(path.exists() for path in names):
        return None, 'a redacted copy is there already'
    unique = uuid.uuid4().hex
    parts = [path.with_name(f'.{path.name}.{unique}.part') for path in names]
    written = False
    try:
        with open(parts[0], 'x', encoding='utf-8') as handle:
            json.dump(redacted, handle, indent=2, ensure_ascii=False, default=str)
        with open(parts[1], 'x', encoding='utf-8') as handle:
            handle.write(render(redacted))
        write_timeline_csv(redacted, str(parts[2]))
        if not replace and any(path.exists() for path in names):
            return None, 'a redacted copy is there already'
        put_in_place(parts, names, unique)
        written = True
    finally:
        for part in parts:
            if part.exists():
                part.unlink()
        if make_folder and not written:
            # The folder this call made, left empty by a failure, would refuse the next try ('must not exist yet'; 3.7, fifth
            # check of the archive search breakdown, X3).
            try:
                folder.rmdir()
            except OSError:
                pass
    return redacted['redaction'], None


def put_in_place(parts, names, unique):
    # Move the written parts of a copy over its three files, all or none: an earlier copy's files are moved aside first and
    # put back when a later move fails (on Windows, a file another program holds open), so that the folder never holds the
    # JSON of one copy beside the timeline of another (3.7, fourth check of the export, R4). The files moved aside are
    # removed once the new copy stands; one that could not be put back is left beside it, under its '.old' name.
    # Every step of taking a failed copy back is tried, each on its own, and then the failure that stopped the copy is passed
    # on; a file moved aside that cannot be removed once the new copy stands is left there, and the copy stands
    # (3.7, fifth check of the export, F11: a second failure stopped the steps after it - files of the earlier copy were left
    # under their '.old' names, or the new JSON and HTML beside no timeline - and a copy that stood was reported as failed).
    aside = [path.with_name(f'.{path.name}.{unique}.old') for path in names]
    moved, placed = [], []
    try:
        for path, old in zip(names, aside):
            if path.exists():
                os.replace(path, old)
                moved.append((old, path))
        for part, path in zip(parts, names):
            os.replace(part, path)
            placed.append(path)
    except OSError:
        undone = [(lambda path=path: path.exists() and path.unlink()) for path in placed]
        undone += [(lambda old=old, path=path: os.replace(old, path)) for old, path in moved]
        for step in undone:
            try:
                step()
            except OSError:
                pass
        raise
    for old, _ in moved:
        try:
            old.unlink()
        except OSError:
            pass


if __name__ == '__main__':
    sys.exit(main())
