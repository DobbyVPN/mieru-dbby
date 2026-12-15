"""Refresh or verify exact repository measurements in README and the spec."""
import argparse
import ast
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def measurements():
    paths = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], cwd=ROOT).decode().split('\0')
    paths = sorted({p for p in paths if p and (ROOT/p).is_file()})
    production = [p for p in paths if p.endswith('.go') and not p.endswith('_test.go')]
    tests = [p for p in paths if p.endswith('_test.go')]
    count = sum(name != 'TestMain' for p in tests for name in re.findall(r'^func (Test[^\s(]*)\(', (ROOT/p).read_text(), re.M))
    python_tests = sum(isinstance(node, ast.FunctionDef) and node.name.startswith('test_')
                       for p in paths if p.startswith('scripts/test_') and p.endswith('.py')
                       for node in ast.walk(ast.parse((ROOT/p).read_text())))
    return {
        'Tracked files': len(paths),
        'Production Go files': len(production),
        'Go test files': len(tests),
        'Go source lines (excluding tests and vendor)': sum((ROOT/p).read_bytes().count(b'\n') for p in production),
        'Top-level tests': count,
        'Python release-policy tests': python_tests,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    for name in ('README.md', 'docs/SPEC.md'):
        path = ROOT/name
        original = path.read_text()
        updated = original
        for label, number in measurements().items():
            pattern = rf'\| {re.escape(label)} \| [0-9]+ \|'
            updated, count = re.subn(pattern, f'| {label} | {number} |', updated)
            if count != 1:
                raise SystemExit(f'{name}: missing or duplicate metric: {label}')
        if args.check:
            if updated != original:
                raise SystemExit(f'{name}: stale metrics; run python3 scripts/update_metrics.py')
        else:
            path.write_text(updated)


if __name__ == '__main__':
    main()
