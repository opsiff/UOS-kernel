#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
extract_hashinfo_table.py

Deterministic extraction of the Linux kernel hash algorithm info
tables (L0102 table-file rule). lib/crypto/hash_info.c carries both
tables inline as const initializers: hash_algo_name[HASH_ALGO__LAST]
(const char * strings) and hash_digest_size[HASH_ALGO__LAST] (const
int, each element initialized from the digest size macro of the same
name). There is no separate generator program. This script

  - parses the string table out of lib/crypto/hash_info.c,
  - reads the enumerator order from include/uapi/linux/hash_info.h and
    asserts the initializer keys follow it,
  - resolves the digest size macros from the headers they are defined
    in (include/crypto/hash_info.h, md5.h, sha1.h, sha2.h, sha3.h,
    streebog.h) and evaluates the constant expressions,
  - emits the Rust tables used by rust/kernel/hash_info.rs.

L0102: table data is produced by this deterministic script, never by
LLM read-through translation. Acceptance is a byte-for-byte diff (100%)
of the generated table against the C source's own tables.

Usage:
    python3 extract_hashinfo_table.py [--tree DIR] [--verify] [--dump DIR]

    --tree DIR    kernel worktree (default: two directories up from here)
    --verify      regenerate the table and diff it byte-for-byte against
                  rust/kernel/hash_info.rs; exit non-zero on any mismatch
    --dump DIR    write a canonical text dump of both tables to DIR
                  (one name|idx|string and one size|idx|macro|value line
                  per entry, the Rust-compiled dump is diffed against it)
"""

import argparse
import os
import re
import sys

HASH_SRC = 'lib/crypto/hash_info.c'
UAPI_HDR = 'include/uapi/linux/hash_info.h'
RS_OUT = 'rust/kernel/hash_info.rs'

MACRO_FILES = [
    ('include/crypto/hash_info.h', [
        'RMD128_DIGEST_SIZE', 'RMD160_DIGEST_SIZE', 'RMD256_DIGEST_SIZE',
        'RMD320_DIGEST_SIZE', 'WP512_DIGEST_SIZE', 'WP384_DIGEST_SIZE',
        'WP256_DIGEST_SIZE', 'TGR128_DIGEST_SIZE', 'TGR160_DIGEST_SIZE',
        'TGR192_DIGEST_SIZE', 'SM3256_DIGEST_SIZE',
    ]),
    ('include/crypto/md5.h', ['MD5_DIGEST_SIZE']),
    ('include/crypto/sha1.h', ['SHA1_DIGEST_SIZE']),
    ('include/crypto/sha2.h', [
        'SHA224_DIGEST_SIZE', 'SHA256_DIGEST_SIZE',
        'SHA384_DIGEST_SIZE', 'SHA512_DIGEST_SIZE',
    ]),
    ('include/crypto/sha3.h', [
        'SHA3_256_DIGEST_SIZE', 'SHA3_384_DIGEST_SIZE',
        'SHA3_512_DIGEST_SIZE',
    ]),
    ('include/crypto/streebog.h', [
        'STREEBOG256_DIGEST_SIZE', 'STREEBOG512_DIGEST_SIZE',
    ]),
]

BEGIN = '// BEGIN GENERATED TABLE (extract_hashinfo_table.py; do not edit)'
END = '// END GENERATED TABLE'


def read(path):
    with open(path, 'r') as fh:
        return fh.read()


def parse_enum(tree):
    """Return the enumerator names of enum hash_algo, __LAST excluded."""
    text = read(os.path.join(tree, UAPI_HDR))
    m = re.search(r'enum hash_algo \{(.*?)\};', text, re.S)
    if not m:
        raise SystemExit('%s: enum hash_algo not found' % UAPI_HDR)
    names = re.findall(r'\b(HASH_ALGO_\w+)\b', m.group(1))
    if not names or names[-1] != 'HASH_ALGO__LAST':
        raise SystemExit('%s: expected HASH_ALGO__LAST as last enumerator'
                         % UAPI_HDR)
    names = names[:-1]
    if len(names) != 23:
        raise SystemExit('%s: expected 23 enumerators, parsed %d'
                         % (UAPI_HDR, len(names)))
    if len(set(names)) != len(names):
        raise SystemExit('%s: duplicate enumerator names' % UAPI_HDR)
    return names


def parse_string_table(tree, enum_names):
    """Extract the 23 hash_algo_name strings from lib/crypto/hash_info.c."""
    text = read(os.path.join(tree, HASH_SRC))
    m = re.search(
        r'const char \*const hash_algo_name\[HASH_ALGO__LAST\]'
        r'\s*=\s*\{(.*?)\};', text, re.S)
    if not m:
        raise SystemExit('%s: hash_algo_name initializer not found'
                         % HASH_SRC)
    entries = re.findall(r'\[(HASH_ALGO_\w+)\]\s*=\s*"([^"]*)"',
                         m.group(1))
    keys = [k for k, _ in entries]
    if keys != enum_names:
        raise SystemExit('%s: string table keys do not follow enum order: %s'
                         % (HASH_SRC, keys))
    values = [v for _, v in entries]
    if len(values) != 23:
        raise SystemExit('%s: expected 23 strings, parsed %d'
                         % (HASH_SRC, len(values)))
    for v in values:
        if '\\' in v or '\n' in v or not v:
            raise SystemExit('%s: unexpected escape or empty string %r'
                             % (HASH_SRC, v))
    return values


def eval_macro(name, expr):
    """Evaluate a constant expression: int literal or (int / int)."""
    expr = expr.strip()
    m = re.fullmatch(r'(\d+)', expr)
    if m:
        return int(m.group(1))
    m = re.fullmatch(r'\(\s*(\d+)\s*/\s*(\d+)\s*\)', expr)
    if m:
        return int(m.group(1)) // int(m.group(2))
    raise SystemExit('macro %s: cannot evaluate constant expression %r'
                     % (name, expr))


def parse_macros(tree):
    """Resolve every macro in MACRO_FILES to an integer value."""
    values = {}
    for rel, names in MACRO_FILES:
        text = read(os.path.join(tree, rel))
        for name in names:
            m = re.search(r'^#define[ \t]+%s[ \t]+(.+)$' % name,
                          text, re.M)
            if not m:
                raise SystemExit('%s: macro %s not found' % (rel, name))
            values[name] = eval_macro(name, m.group(1))
    return values


def parse_size_table(tree, enum_names, macros):
    """Extract the 23 hash_digest_size initializers from the C file."""
    text = read(os.path.join(tree, HASH_SRC))
    m = re.search(
        r'const int hash_digest_size\[HASH_ALGO__LAST\]\s*=\s*'
        r'\{(.*?)\};', text, re.S)
    if not m:
        raise SystemExit('%s: hash_digest_size initializer not found'
                         % HASH_SRC)
    entries = re.findall(r'\[(HASH_ALGO_\w+)\]\s*=\s*(\w+),',
                         m.group(1))
    keys = [k for k, _ in entries]
    if keys != enum_names:
        raise SystemExit('%s: size table keys do not follow enum order: %s'
                         % (HASH_SRC, keys))
    sizes = []
    for key, macro in entries:
        if macro not in macros:
            raise SystemExit('%s: macro %s of %s not in MACRO_FILES'
                             % (HASH_SRC, macro, key))
        sizes.append((macro, macros[macro]))
    if len(sizes) != 23:
        raise SystemExit('%s: expected 23 sizes, parsed %d'
                         % (HASH_SRC, len(sizes)))
    return sizes


def parse_tables(tree):
    enum_names = parse_enum(tree)
    strings = parse_string_table(tree, enum_names)
    macros = parse_macros(tree)
    sizes = parse_size_table(tree, enum_names, macros)
    return enum_names, strings, sizes


def render(enum_names, strings, sizes):
    out = []
    out.append(BEGIN)
    out.append('')
    out.append('const HASH_ALGO__LAST: usize = %d;' % len(enum_names))
    out.append('')
    out.append('/// Hash algorithm names, indexed by enum hash_algo')
    out.append('/// (include/uapi/linux/hash_info.h).')
    out.append('#[no_mangle]')
    out.append('pub static hash_algo_name: [NamePtr; HASH_ALGO__LAST] = [')
    for key, value in zip(enum_names, strings):
        out.append('    // %s' % key)
        out.append('    NamePtr::from_literal(c"%s"),' % value)
    out.append('];')
    out.append('')
    out.append('/// Hash algorithm digest sizes in bytes, indexed by')
    out.append('/// enum hash_algo (include/uapi/linux/hash_info.h).')
    out.append('#[no_mangle]')
    out.append(
        'pub static hash_digest_size: [core::ffi::c_int; HASH_ALGO__LAST] = [')
    values = [str(value) for _, value in sizes]
    out.append('    ' + ', '.join(values) + ',')
    out.append('];')
    out.append('')
    out.append(END)
    return '\n'.join(out) + '\n'


def parse_rs_section(tree):
    text = read(os.path.join(tree, RS_OUT))
    start = text.find(BEGIN)
    end = text.find(END)
    if start < 0 or end < 0 or end <= start:
        raise SystemExit('%s: generated section markers not found' % RS_OUT)
    return text[start:end + len(END)] + '\n'


def dump(enum_names, strings, sizes, path):
    lines = []
    for idx, (key, value) in enumerate(zip(enum_names, strings)):
        lines.append('name|%d|%s|%s' % (idx, key, value))
    for idx, (key, (macro, value)) in enumerate(zip(enum_names, sizes)):
        lines.append('size|%d|%s|%s|%d' % (idx, key, macro, value))
    with open(path, 'w') as fh:
        fh.write('\n'.join(lines) + '\n')
    return len(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tree', default=os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', '..')))
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--dump', metavar='DIR')
    args = ap.parse_args()

    enum_names, strings, sizes = parse_tables(args.tree)
    rendered = render(enum_names, strings, sizes)
    print('parsed: %d enumerators, %d strings, %d sizes (keys follow enum '
          'order)' % (len(enum_names), len(strings), len(sizes)),
          file=sys.stderr)

    if args.verify:
        committed = parse_rs_section(args.tree)
        if committed != rendered:
            print('VERIFY-FAIL: generated table differs from %s' % RS_OUT,
                  file=sys.stderr)
            sys.exit(1)
        print('VERIFY-OK: 23/23 strings and 23/23 sizes match %s byte for '
              'byte (diff=0)' % RS_OUT, file=sys.stderr)

    if args.dump:
        os.makedirs(args.dump, exist_ok=True)
        path = os.path.join(args.dump, 'canonical-c.txt')
        n = dump(enum_names, strings, sizes, path)
        print('DUMP-OK: wrote %s (%d lines)' % (path, n), file=sys.stderr)

    if not args.verify and not args.dump:
        sys.stdout.write(rendered)


if __name__ == '__main__':
    main()
