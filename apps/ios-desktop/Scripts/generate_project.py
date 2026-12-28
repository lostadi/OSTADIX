#!/usr/bin/env python3
"""Generate the checked-in Xcode project and shared scheme using only Python 3.

Normal builds open the supplied project directly. Regenerating a project resets
manual Xcode edits including a local signing team, so overwrites require --force.
"""
import argparse
import json
import re
import sys
from pathlib import Path
from uuid import uuid5, NAMESPACE_URL
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
APP = 'OstadixDesktop'
PROJECT = ROOT / (APP + '.xcodeproj')
SWIFT = ['App.swift', 'Workspace.swift', 'Phone.swift', 'Desktop.swift']
objects = {}


def obj(label, isa, **fields):
    key = uuid5(NAMESPACE_URL, APP + '/' + label).hex[:24].upper()
    assert key not in objects, label
    objects[key] = dict(isa=isa, **fields)
    return key


def serialize(value, depth=0):
    """OpenStep ASCII plist for the Xcode project."""
    tabs = '\t' * depth
    if isinstance(value, dict):
        if not value:
            return '{}'
        return '{\n' + ''.join(
            tabs + '\t' + k + ' = ' + serialize(v, depth + 1) + ';\n'
            for k, v in value.items()) + tabs + '}'
    if isinstance(value, list):
        if not value:
            return '()'
        return '(\n' + ''.join(
            tabs + '\t' + serialize(v, depth + 1) + ',\n' for v in value) + tabs + ')'
    text = str(value)
    return text if re.fullmatch(r'[a-zA-Z0-9_.]+', text) else json.dumps(text)


def file(path, kind, tree='<group>', name=None):
    attrs = dict(lastKnownFileType=kind, path=path, sourceTree=tree)
    if name:
        attrs['name'] = name
    return obj(path, 'PBXFileReference', **attrs)


def group(label, children, **attrs):
    return obj(label, 'PBXGroup', children=children, sourceTree='<group>', **attrs)


def phase(kind, files=(), **attrs):
    refs = [obj('build/' + ref, 'PBXBuildFile', fileRef=ref) for ref in files]
    return obj('phase/' + kind, 'PBX' + kind + 'BuildPhase', buildActionMask=2147483647,
               files=refs, runOnlyForDeploymentPostprocessing=0, **attrs)


def configs(scope, settings, debug=None, release=None):
    ids = []
    for name, extra in [('Debug', debug), ('Release', release)]:
        ids.append(obj(scope + '/' + name, 'XCBuildConfiguration', name=name,
                       buildSettings={**settings, **(extra or {})}))
    return obj(scope + '/configs', 'XCConfigurationList', buildConfigurations=ids,
               defaultConfigurationIsVisible=0, defaultConfigurationName='Release')


def generate_project():
    sources = [file(path, 'sourcecode.swift') for path in SWIFT]
    desktop = group('Desktop', sources + [file('Bridge.h', 'sourcecode.c.h'),
                                          file('Info.plist', 'text.plist.xml')], path='Desktop')
    libraries = [file('System/Library/Frameworks/' + f + '.framework', 'wrapper.framework',
                      'SDKROOT', f + '.framework') for f in ['UIKit', 'Foundation', 'GameController', 'Security', 'SystemConfiguration', 'CoreFoundation']]
    libraries.append(file('libostadix_phone.a', 'archive.ar', 'BUILT_PRODUCTS_DIR'))
    framework_group = group('Frameworks', libraries, name='Frameworks')
    product = obj('app', 'PBXFileReference', explicitFileType='wrapper.application',
                  includeInIndex=0, path=APP + '.app', sourceTree='BUILT_PRODUCTS_DIR')
    products = group('Products', [product], name='Products')
    engine = group('Engine', [file('Cargo.toml', 'text'), file('Cargo.lock', 'text'),
                              file('src', 'folder')], path='Engine')
    scripts = group('Scripts', [file('build_engine.sh', 'text.script.sh'),
                                file('generate_project.py', 'text.script.python')], path='Scripts')
    main = group('main', [desktop, engine, scripts, framework_group, products])

    # Cargo handles incremental Rust builds. Always run the dependency check
    # because sources in path dependencies can also invalidate the archive.
    rust = phase('ShellScript', name='Build Rust engine', alwaysOutOfDate=1,
                 inputPaths=['$(SRCROOT)/Scripts/build_engine.sh', '$(SRCROOT)/Engine/Cargo.toml',
                             '$(SRCROOT)/Engine/Cargo.lock'],
                 outputPaths=['$(BUILT_PRODUCTS_DIR)/libostadix_phone.a'],
                 shellPath='/bin/sh', shellScript='/bin/sh "$SRCROOT/Scripts/build_engine.sh"\n',
                 showEnvVarsInLog=0)
    phases = [rust, phase('Sources', sources), phase('Frameworks', libraries), phase('Resources')]
    project_config = configs('project', dict(
        ARCHS='arm64', CLANG_ENABLE_MODULES='YES', CLANG_ENABLE_OBJC_ARC='YES',
        ENABLE_USER_SCRIPT_SANDBOXING='NO', IPHONEOS_DEPLOYMENT_TARGET='17.0',
        SDKROOT='iphoneos', SWIFT_VERSION='5.0',
    ), debug=dict(DEBUG_INFORMATION_FORMAT='dwarf', ENABLE_TESTABILITY='YES',
                  GCC_OPTIMIZATION_LEVEL=0, SWIFT_ACTIVE_COMPILATION_CONDITIONS='DEBUG $(inherited)',
                  SWIFT_OPTIMIZATION_LEVEL='-Onone'),
       release=dict(DEBUG_INFORMATION_FORMAT='dwarf-with-dsym', SWIFT_COMPILATION_MODE='wholemodule',
                    SWIFT_OPTIMIZATION_LEVEL='-O', VALIDATE_PRODUCT='YES'))
    target_config = configs('target', dict(
        CODE_SIGN_STYLE='Automatic', GENERATE_INFOPLIST_FILE='NO', INFOPLIST_FILE='Desktop/Info.plist',
        LD_RUNPATH_SEARCH_PATHS=['$(inherited)', '@executable_path/Frameworks'],
        PRODUCT_BUNDLE_IDENTIFIER='com.leeostadi.ostadix.desktop', PRODUCT_NAME='$(TARGET_NAME)',
        SUPPORTED_PLATFORMS='iphoneos iphonesimulator', SUPPORTS_MACCATALYST='NO',
        SUPPORTS_MAC_DESIGNED_FOR_IPHONE_IPAD='NO', SUPPORTS_XR_DESIGNED_FOR_IPHONE_IPAD='NO',
        SWIFT_OBJC_BRIDGING_HEADER='Desktop/Bridge.h', TARGETED_DEVICE_FAMILY='1'))
    target = obj('target', 'PBXNativeTarget', buildConfigurationList=target_config,
                 buildPhases=phases, buildRules=[], dependencies=[], name=APP, productName=APP,
                 productReference=product, productType='com.apple.product-type.application')
    root = obj('project', 'PBXProject',
               attributes=dict(BuildIndependentTargetsInParallel='YES', LastUpgradeCheck=1600,
                               TargetAttributes={target: dict(CreatedOnToolsVersion='16.0',
                                                               ProvisioningStyle='Automatic')}),
               buildConfigurationList=project_config, compatibilityVersion='Xcode 14.0',
               developmentRegion='en', hasScannedForEncodings=0, knownRegions=['en', 'Base'],
               mainGroup=main, productRefGroup=products, projectDirPath='', projectRoot='',
               targets=[target])
    document = dict(archiveVersion=1, classes={}, objectVersion=56, objects=objects, rootObject=root)
    return '// !$*UTF8*$!\n' + serialize(document) + '\n', target


def generate_scheme(target):
    def reference(parent):
        ET.SubElement(parent, 'BuildableReference', BuildableIdentifier='primary',
                      BlueprintIdentifier=target, BuildableName=APP + '.app',
                      BlueprintName=APP, ReferencedContainer='container:' + PROJECT.name)

    scheme = ET.Element('Scheme', LastUpgradeVersion='1600', version='1.7')
    build = ET.SubElement(scheme, 'BuildAction', parallelizeBuildables='YES',
                          buildImplicitDependencies='YES')
    entries = ET.SubElement(build, 'BuildActionEntries')
    reference(ET.SubElement(entries, 'BuildActionEntry', buildForTesting='YES',
                            buildForRunning='YES', buildForProfiling='YES',
                            buildForArchiving='YES', buildForAnalyzing='YES'))
    lldb = dict(selectedDebuggerIdentifier='Xcode.DebuggerFoundation.Debugger.LLDB',
                selectedLauncherIdentifier='Xcode.DebuggerFoundation.Launcher.LLDB')
    test = ET.SubElement(scheme, 'TestAction', buildConfiguration='Debug',
                         shouldUseLaunchSchemeArgsEnv='YES', **lldb)
    ET.SubElement(test, 'Testables')
    launch = ET.SubElement(scheme, 'LaunchAction', buildConfiguration='Debug',
                           launchStyle='0', useCustomWorkingDirectory='NO',
                           ignoresPersistentStateOnLaunch='NO', debugDocumentVersioning='YES',
                           debugServiceExtension='internal', allowLocationSimulation='YES', **lldb)
    profile = ET.SubElement(scheme, 'ProfileAction', buildConfiguration='Release',
                            shouldUseLaunchSchemeArgsEnv='YES', savedToolIdentifier='',
                            useCustomWorkingDirectory='NO', debugDocumentVersioning='YES')
    for parent in [launch, profile]:
        reference(ET.SubElement(parent, 'BuildableProductRunnable', runnableDebuggingMode='0'))
    ET.SubElement(scheme, 'AnalyzeAction', buildConfiguration='Debug')
    ET.SubElement(scheme, 'ArchiveAction', buildConfiguration='Release', revealArchiveInOrganizer='YES')
    if hasattr(ET, 'indent'):
        ET.indent(scheme, space='   ')
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(scheme, encoding='unicode') + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument('--force', action='store_true', help='replace local project changes')
    options.add_argument('--check', action='store_true', help='compare generated files without writing')
    args = parser.parse_args()
    project, target = generate_project()
    outputs = {PROJECT / 'project.pbxproj': project,
               PROJECT / 'xcshareddata' / 'xcschemes' / (APP + '.xcscheme'): generate_scheme(target)}
    changed = {p: v for p, v in outputs.items() if not p.exists() or p.read_bytes() != v.encode()}
    for path in changed:
        if args.check or (path.exists() and not args.force):
            print('Generated file differs: ' + str(path), file=sys.stderr)
            return 1
    for path, value in changed.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value.encode())
    return 0


if __name__ == '__main__':
    sys.exit(main())
