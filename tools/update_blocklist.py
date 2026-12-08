#!/usr/bin/env python3
"""Refresh the bundled blocklist from its two open sources and merge.

Sources (both MIT):
  anti-AD           https://github.com/privacy-protection-tools/anti-AD
                    (raw: anti-ad-domains.txt, one domain per line)
  StevenBlack/hosts https://github.com/StevenBlack/hosts
                    (raw: hosts, "0.0.0.0 domain" lines)

Output: Sources/HAoBlock/Resources/blocklist.txt (plain domains, sorted).

Safety: drop Apple system domains (blocking them would break the device
itself) and anything that is not a plausible multi-label domain.
Run from the repo root: python3 tools/update_blocklist.py
"""
import os
import re
import sys
import tempfile
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(REPO, 'Sources', 'HAoBlock', 'Resources', 'blocklist.txt')

ANTI_AD_URL = 'https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-domains.txt'
STEVENBLACK_URL = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'

DOMAIN_RE = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$')

# Safety lists below are an offline mirror of Sources/Shared/RuleEngine.swift
# (safetyExcludeSuffixes / safetyExactExclusions / isValidDomain): keep both
# in sync. The in-app updater (RuleUpdater.swift) uses the Swift side.
SAFETY_EXCLUDE_SUFFIXES = (
    'apple.com', 'icloud.com', 'mzstatic.com', 'aaplimg.com',
    'cdn-apple.com', 'apple-dns.net', 'apple.com.cn',
)
SAFETY_EXACT = {'localhost', 'localhost.localdomain', 'broadcasthost'}


def norm(raw):
    d = raw.strip().lower()
    if d.startswith('*.'):
        d = d[2:]
    if d.endswith('.'):
        d = d[:-1]
    return d


def excluded(d):
    if d in SAFETY_EXACT:
        return True
    # A dotted quad is an IP address, not a domain.
    if all(part.isdigit() for part in d.split('.')):
        return True
    return any(d == s or d.endswith('.' + s) for s in SAFETY_EXCLUDE_SUFFIXES)


def fetch(url, dest):
    req = urllib.request.Request(url, headers={'User-Agent': 'HAoBlock-update/1.0'})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, 'wb') as f:
        f.write(r.read())


def main():
    tmp = tempfile.mkdtemp(prefix='haoblock-lists-')
    anti_path = os.path.join(tmp, 'anti-ad-domains.txt')
    sb_path = os.path.join(tmp, 'stevenblack-hosts.txt')
    fetch(ANTI_AD_URL, anti_path)
    fetch(STEVENBLACK_URL, sb_path)

    domains = set()
    anti_ver = ''
    with open(anti_path, encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if line.startswith('#VER='):
                anti_ver = line[5:]
            if not line or line.startswith('#'):
                continue
            d = norm(line)
            if not DOMAIN_RE.match(d) or excluded(d):
                continue
            domains.add(d)
    anti_count = len(domains)

    sb_date = ''
    with open(sb_path, encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if line.startswith('# Date:'):
                sb_date = line[8:].strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            ip, name = parts[0], parts[1]
            if ip.startswith('::') or ip.startswith('fe80'):
                continue
            if ip not in ('0.0.0.0', '127.0.0.1'):
                continue
            d = norm(name)
            if not DOMAIN_RE.match(d) or excluded(d):
                continue
            domains.add(d)
    sb_count = len(domains) - anti_count

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    header = [
        '# HAoBlock built-in blocklist',
        '# Sources: anti-AD (MIT, https://github.com/privacy-protection-tools/anti-AD) '
        '+ StevenBlack/hosts (MIT, https://github.com/StevenBlack/hosts)',
        '# Generated 2026-12-08. One domain per line; suffix matching applies',
        '# (blocking example.com also blocks a.example.com).',
        f'# Domains: {len(domains)}',
    ]
    with open(OUT, 'w', encoding='utf-8') as f:
        f.write('\n'.join(header) + '\n')
        for d in sorted(domains):
            f.write(d + '\n')
    print('anti-AD: %s (%d kept)' % (anti_ver, anti_count))
    print('StevenBlack: %s (%d kept)' % (sb_date, sb_count))
    print('merged unique: %d' % len(domains))
    print('wrote %s (%d bytes)' % (OUT, os.path.getsize(OUT)))


if __name__ == '__main__':
    main()
