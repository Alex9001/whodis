#!/usr/bin/env python3
"""Generate literal NSIS uninstall instructions from the packaged file tree."""
import argparse
from pathlib import Path
import stat
import unicodedata


def checked_mode(path):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or
            getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f'Link or reparse point in stage: {path}')
    return info.st_mode


def validate_name(name):
    if (any(unicodedata.category(c) == 'Cc' or c in r'\:*?<>|' for c in name)
            or name.endswith(('.', ' ')) or '${' in name or '$%' in name):
        raise ValueError(f'Unsafe staged name: {name!r}')
    device = name.partition('.')[0].rstrip().upper()
    if device in {'CON', 'NUL', 'PRN', 'AUX', 'CONIN$', 'CONOUT$'} or (
            device.startswith(('COM', 'LPT')) and len(device) == 4 and device[3] in '123456789¹²³'):
        raise ValueError(f'Reserved device name: {name!r}')


def quoted(relative):
    escaped = relative.replace('/', '\\').replace('$', '$$').replace('"', r'$\"')
    return f'"$INSTDIR\\{escaped}"'


def generate(stage, output):
    if not stat.S_ISDIR(checked_mode(stage)):
        raise ValueError(f'Stage must be a directory: {stage}')
    if output.resolve().is_relative_to(stage.resolve()):
        raise ValueError('Manifest must be outside the stage')

    files, directories = [], []

    def visit(directory):
        seen = set()
        for entry in directory.iterdir():
            validate_name(entry.name)
            key = entry.name.casefold()
            if key in seen or (directory == stage and key == 'uninstall.exe'):
                raise ValueError(f'Colliding or reserved staged path: {entry}')
            seen.add(key)
            mode = checked_mode(entry)
            relative = entry.relative_to(stage).as_posix()
            if stat.S_ISDIR(mode):
                directories.append(relative)
                visit(entry)
            elif stat.S_ISREG(mode):
                files.append(relative)
            else:
                raise ValueError(f'Unsupported staged file type: {entry}')

    visit(stage)
    lines = [f'Delete {quoted(path)}' for path in sorted(files)]
    for path in sorted(directories, key=lambda p: (-p.count('/'), p)):
        lines.append(f'RMDir {quoted(path)}')
    lines.extend([r'Delete "$INSTDIR\Uninstall.exe"', 'SetOutPath "$LOCALAPPDATA"', 'RMDir "$INSTDIR"'])
    output.write_text('\n'.join(lines) + '\n', encoding='utf-8-sig')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        generate(args.stage, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
