#!/usr/bin/env python3
"""Validate HAoBlock.xcodeproj/project.pbxproj + scheme (no Xcode needed).

Checks:
 1. Every 24-digit object id is defined exactly once, and every reference
    to one resolves.
 2. Every file reference resolves to a real file on disk (group paths
    walked from the project root).
 3. Each target's Sources/Resources phases contain exactly the intended
    files; the app embeds the extension; dependencies are app->ext,
    tests->app.
 4. Required build settings exist (bundle ids, entitlements, Info.plist
    paths, deployment target, product types).
 5. The shared scheme's BlueprintIdentifiers match the target ids.
"""
import os
import re
import sys

REPO = sys.argv[1] if len(sys.argv) > 1 else os.getcwd()
PBX = os.path.join(REPO, 'HAoBlock.xcodeproj', 'project.pbxproj')
SCHEME = os.path.join(REPO, 'HAoBlock.xcodeproj', 'xcshareddata',
                      'xcschemes', 'HAoBlock.xcscheme')

errors = []


def check(cond, msg):
    if not cond:
        errors.append(msg)


text = open(PBX).read()
defined = re.findall(r'^\t\t([0-9A-F]{24}) /\*', text, re.M)
check(len(defined) == len(set(defined)), 'duplicate object ids')
defined = set(defined)
referenced = set(re.findall(r'[^0-9A-F]([0-9A-F]{24})[^0-9A-F]', text))
# IDs that appear only as a definition line are still referenced elsewhere;
# every referenced id must be defined.
missing = referenced - defined
check(not missing, 'referenced but undefined ids: %s' % sorted(missing))

# --- group paths -> disk files -------------------------------------------
# Parse PBXGroup children + path, then walk from the root group.
groups = {}
for m in re.finditer(
        r'([0-9A-F]{24}) /\* (\S+) \*/ = \{isa = PBXGroup; children = \(([^)]*)\);(?: path = (\S+);)? sourceTree = "<group>"; \};',
        text):
    gid, _name, kids, path = m.groups()
    kids = re.findall(r'([0-9A-F]{24})', kids)
    groups[gid] = (path, kids)

filerefs = {}
for m in re.finditer(
        r'([0-9A-F]{24}) /\* (.+?) \*/ = \{isa = PBXFileReference; (?:lastKnownFileType = (\S+); path = (\S+);|explicitFileType = (\S+); includeInIndex = 0; path = (\S+);)',
        text):
    gid = m.group(1)
    filerefs[gid] = (m.group(4) or m.group(6), m.group(2))


def group_disk_path(gid):
    # Returns disk path of a group by walking up: groups only store their
    # own path segment, so reconstruct via parent search.
    for parent, (ppath, kids) in groups.items():
        if gid in kids:
            base = group_disk_path(parent)
            seg = groups[gid][0]
            return os.path.join(base, seg) if seg else base
    return ''  # root group


# root group is mainGroup
m = re.search(r'mainGroup = ([0-9A-F]{24});', text)
root = m.group(1)


def resolve_file(fid):
    # find the group that contains fid, then its disk dir + file name
    for gid, (ppath, kids) in groups.items():
        if fid in kids:
            return os.path.join(group_disk_path(gid), filerefs[fid][0])
    return None


for fid_, (fname, _disp) in filerefs.items():
    if fname in ('HAoBlock.app', 'HAoBlockDNSProxy.appex', 'HAoBlockTests.xctest', 'HAoBlockWidget.appex', 'HAoBlockSafari.appex'):
        continue  # built products, not on disk
    disk = resolve_file(fid_)
    check(disk is not None, 'file %s is in no group' % fname)
    if disk:
        check(os.path.exists(os.path.join(REPO, disk)),
              'missing on disk: %s (ref %s)' % (disk, fname))

# --- phases ---------------------------------------------------------------
def phase_files(phase_id):
    m = re.search(re.escape(phase_id) + r' /\* \w+ \*/ = \{isa = PBX\w+BuildPhase;.*?files = \(([^)]*)\);',
                  text, re.S)
    if not m:
        return []
    out = []
    for bf in re.findall(r'([0-9A-F]{24})', m.group(1)):
        bm = re.search(re.escape(bf) + r' /\* (.+?) in \w+ \*/ = \{isa = PBXBuildFile; fileRef = ([0-9A-F]{24})',
                       text)
        if bm:
            out.append(bm.group(1))
    return out


def target_block(name):
    m = re.search(r'([0-9A-F]{24}) /\* %s \*/ = \{isa = PBXNativeTarget; (.*?)\};' % name,
                  text, re.S)
    return m


for name, want_sources in [
        ('HAoBlock', ['HAoBlockApp.swift', 'ProxyController.swift', 'ContentView.swift',
                      'RulesView.swift', 'AboutView.swift', 'RuleUpdater.swift',
                      'RuleEngine.swift', 'DNSMessage.swift', 'SharedStore.swift',
                      'PacketBuilder.swift', 'SettingsViews.swift', 'Intents.swift',
                      'SNIParser.swift']),
        ('HAoBlockDNSProxy', ['PacketTunnelProvider.swift', 'PacketBuilder.swift',
                              'StatsRecorder.swift',
                              'RuleEngine.swift', 'DNSMessage.swift', 'SharedStore.swift',
                              'RuleUpdater.swift', 'FullTunnel.swift', 'SNIParser.swift']),
        ('HAoBlockWidget', ['HAoBlockWidget.swift', 'SharedStore.swift', 'RuleEngine.swift']),
        ('HAoBlockSafari', ['ContentBlockerRequestHandler.swift']),
        ('HAoBlockTests', ['HAoBlockTests.swift', 'RuleEngineTests.swift', 'DNSMessageTests.swift',
                           'PacketBuilderTests.swift', 'RuleUpdaterTests.swift',
                           'SNIParserTests.swift'])]:
    m = target_block(name)
    check(m is not None, 'target %s missing' % name)
    if m:
        phases = re.findall(r'([0-9A-F]{24}) /\* (Sources|Frameworks|Resources|Embed App Extensions) \*/',
                            m.group(2))
        phased = dict((kind, pid) for pid, kind in phases)
        got = sorted(phase_files(phased['Sources']))
        check(got == sorted(want_sources),
              '%s Sources mismatch: got %s want %s' % (name, got, sorted(want_sources)))

app = target_block('HAoBlock')
check(app is not None and 'Embed App Extensions' in app.group(2),
      'app target has no Embed App Extensions phase')


def target_dependencies(name):
    m = target_block(name)
    if not m:
        return []
    dm = re.search(r'dependencies = \(([^)]*)\);', m.group(2))
    if not dm:
        return []
    out = []
    for dep_id in re.findall(r'([0-9A-F]{24})', dm.group(1)):
        tm = re.search(re.escape(dep_id) + r' /\* PBXTargetDependency \*/ = \{isa = PBXTargetDependency; target = ([0-9A-F]{24})',
                       text)
        if tm:
            nm = re.search(re.escape(tm.group(1)) + r' /\* (\S+) \*/ = \{isa = PBXNativeTarget;',
                           text)
            out.append(nm.group(1) if nm else tm.group(1))
    return out


check('HAoBlockDNSProxy' in target_dependencies('HAoBlock'),
      'app target does not depend on the extension')
tests = target_block('HAoBlockTests')
check('HAoBlock' in target_dependencies('HAoBlockTests'),
      'tests target does not depend on the app')
ext = target_block('HAoBlockDNSProxy')
check(ext is not None and 'com.apple.product-type.app-extension' in ext.group(2),
      'extension product type wrong')
check(app is not None and 'com.apple.product-type.application' in app.group(2),
      'app product type wrong')

# --- build settings --------------------------------------------------------
for needle in [
        'PRODUCT_BUNDLE_IDENTIFIER = com.haostudio.haoblock;',
        'PRODUCT_BUNDLE_IDENTIFIER = com.haostudio.haoblock.dnsproxy;',
        'PRODUCT_BUNDLE_IDENTIFIER = com.haostudio.haoblock.tests;',
        'CODE_SIGN_ENTITLEMENTS = "Sources/HAoBlock/HAoBlock.entitlements"',
        'CODE_SIGN_ENTITLEMENTS = "Sources/HAoBlockDNSProxy/HAoBlockDNSProxy.entitlements"',
        'INFOPLIST_FILE = "Sources/HAoBlock/Resources/Info.plist"',
        'INFOPLIST_FILE = "Sources/HAoBlockDNSProxy/Resources/Info.plist"',
        'IPHONEOS_DEPLOYMENT_TARGET = 18.0',
        'MARKETING_VERSION = 0.1.0',
        'CURRENT_PROJECT_VERSION = 6',
        'PRODUCT_BUNDLE_IDENTIFIER = com.haostudio.haoblock.widget;',
        'CODE_SIGN_ENTITLEMENTS = "Sources/HAoBlockWidget/HAoBlockWidget.entitlements"',
        'INFOPLIST_FILE = "Sources/HAoBlockWidget/Info.plist"',
        'PRODUCT_BUNDLE_IDENTIFIER = com.haostudio.haoblock.safari;',
        'CODE_SIGN_ENTITLEMENTS = "Sources/HAoBlockSafari/HAoBlockSafari.entitlements"',
        'INFOPLIST_FILE = "Sources/HAoBlockSafari/Info.plist"',
        'APPLICATION_EXTENSION_API_ONLY = YES',
        'ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon',
]:
    check(needle in text, 'build setting / key missing: %s' % needle)
ext_plist = open(os.path.join(REPO, 'Sources', 'HAoBlockDNSProxy', 'Resources', 'Info.plist')).read()
check('com.apple.networkextension.packet-tunnel' in ext_plist,
      'extension Info.plist missing packet-tunnel point identifier')
check('$(PRODUCT_MODULE_NAME).PacketTunnelProvider' in ext_plist,
      'extension Info.plist missing principal class')
check(text.count('IPHONEOS_DEPLOYMENT_TARGET = 18.0') >= 10,
      'deployment target not on all configs')

# --- scheme -----------------------------------------------------------------
scheme = open(SCHEME).read()
for name, tid in [('HAoBlock', None), ('HAoBlockDNSProxy', None), ('HAoBlockTests', None)]:
    pass
targets = dict(re.findall(
    r'([0-9A-F]{24}) /\* (HAoBlock|HAoBlockDNSProxy|HAoBlockTests) \*/ = \{isa = PBXNativeTarget;',
    text))
for tname, tid in targets.items():
    check(tid in scheme, 'scheme missing BlueprintIdentifier for %s' % tname)
check('HAoBlockDNSProxy.appex' in scheme, 'scheme missing appex entry')
check('HAoBlockTests.xctest' in scheme, 'scheme missing test entry')

if errors:
    print('FAIL (%d):' % len(errors))
    for e in errors:
        print(' -', e)
    sys.exit(1)
print('project check OK: %d objects, all references resolve, all files on disk' % len(defined))
