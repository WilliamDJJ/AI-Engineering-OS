"""Read the narrow arm64 linker CodeDirectory profile used by integrated staging."""
import hashlib
import struct
from stage_io import require, sha
from stage_object import load_commands

CODE_SIGNATURE = 0x1D
BUILD_VERSION = 0x32
SEGMENT_64 = 0x19
LINKER_FLAGS = 0x20002  # CS_ADHOC | CS_LINKER_SIGNED


def packed_version(text):
    fields = text.split('.') if type(text) is str else []
    require(1 <= len(fields) <= 3 and all(part.isascii() and part.isdigit()
            and len(part) <= 5 for part in fields), 'LINK_VERSION_FORMAT')
    major, minor, patch = (list(map(int, fields)) + [0, 0])[:3]
    require(0 < major <= 65535 and minor <= 255 and patch <= 255, 'LINK_VERSION_FORMAT')
    return (major << 16) | (minor << 8) | patch



def linker_signature(data, identifier, sdk_version, linker_version):
    """Inspect bytes only. The caller separately binds their job, path and ownership."""
    require(32 <= len(data) <= 16777216, 'INTEGRATED_LINK_HEADER')
    magic, cpu, subtype, kind, count, size, _, reserved = struct.unpack_from('<8I', data)
    require((magic, cpu, subtype, kind, reserved) == (0xfeedfacf, 0x0100000c, 0, 2, 0),
            'INTEGRATED_LINK_TYPE')
    commands = list(load_commands(data, count, size, 'INTEGRATED_LINK'))
    signature = None
    build = None
    text_range = None
    linkedit_range = None
    entry_point = None
    segment_ends = []
    for command, at, length in commands:
        require(command != (CODE_SIGNATURE | 0x80000000),
                'INTEGRATED_SIGNATURE_COMMAND_INDETERMINATE')
        if command == CODE_SIGNATURE:
            require(signature is None and length == 16, 'LINK_SIGNATURE_COMMAND')
            signature = struct.unpack_from('<II', data, at + 8)
        elif command == 0x80000028:  # LC_MAIN
            require(entry_point is None and length == 24, 'LINK_ENTRY_POINT')
            entry_point, _ = struct.unpack_from('<2Q', data, at + 8)
        elif command == BUILD_VERSION:
            require(build is None and length >= 24, 'LINK_BUILD_VERSION')
            platform, minimum, sdk, tools = struct.unpack_from('<4I', data, at + 8)
            require(1 <= tools <= 32 and length == 24 + 8 * tools, 'LINK_BUILD_VERSION')
            ld = [v for tool, v in struct.iter_unpack('<2I', data[at+24:at+length]) if tool == 3]
            require(ld == [packed_version(linker_version)] and platform == 1
                    and minimum == packed_version('13.0') and sdk == packed_version(sdk_version),
                    'LINK_BUILD_VERSION')
            build = (minimum, sdk, ld[0])
        elif command == SEGMENT_64:
            require(length >= 72, 'LINK_SEGMENT')
            name, _, _, offset, amount, maximum, protection, sections, _ = struct.unpack_from(
                '<16sQQQQiiII', data, at + 8)
            require(length == 72 + 80 * sections and offset + amount <= len(data), 'LINK_SEGMENT')
            if name != b'__LINKEDIT'.ljust(16, b'\0') and amount:
                segment_ends.append(offset + amount)
            if name == b'__TEXT'.ljust(16, b'\0'):
                require(text_range is None and offset == 0 and amount >= 32 + size
                        and protection == maximum == 5, 'LINK_TEXT_SEGMENT')
                text_range = (offset, amount)
            elif name == b'__LINKEDIT'.ljust(16, b'\0'):
                require(linkedit_range is None and protection == maximum == 1, 'LINK_EDIT_SEGMENT')
                linkedit_range = (offset, offset + amount)
    require(signature is not None, 'LINK_SIGNATURE_MISSING')
    require(build is not None and text_range is not None and linkedit_range is not None,
            'LINK_BUILD_LAYOUT')
    require(entry_point is not None and 32 + size <= entry_point < text_range[1]
            and all(end <= linkedit_range[0] for end in segment_ends), 'LINK_ENTRY_POINT')
    offset, extent = signature
    require(32 + size <= text_range[1] <= linkedit_range[0] <= offset
            and linkedit_range[1] == offset + extent == len(data)
            and offset % 16 == 0 and extent >= 20 + 88, 'LINK_SIGNATURE_RANGE')
    blob = memoryview(data)[offset:]
    magic, used, slots, slot, position = struct.unpack_from('>5I', blob)
    # Exactly one primary CodeDirectory. No CMS, alternate directories, requirements or entitlements.
    require(magic == 0xfade0cc0 and (slots, slot, position) == (1, 0, 20),
            'LINK_SIGNATURE_SLOTS')
    require(108 <= used <= extent and extent - used < 16 and not any(blob[used:]),
            'LINK_SIGNATURE_LENGTH')
    cd = blob[20:used]
    magic, length, version, flags, hashes, ident, special, pages, limit = struct.unpack_from('>9I', cd)
    require(magic == 0xfade0c02 and length == len(cd) and version == 0x20400,
            'LINK_CODEDIRECTORY_FORMAT')
    require(flags == LINKER_FLAGS and special == 0, 'LINK_CODEDIRECTORY_SIGNER')
    width, algorithm, platform, shift = struct.unpack_from('>4B', cd, 36)
    spare, scatter, team, spare3, limit64, base, span, exec_flags = struct.unpack_from('>4I4Q', cd, 40)
    require((width, algorithm, platform) == (32, 2, 0) and shift in (12, 14)
            and (spare, scatter, team, spare3, limit64) == (0, 0, 0, 0, 0)
            and limit == offset and base == 0 and entry_point < span <= text_range[1]
            and exec_flags == 1, 'LINK_CODEDIRECTORY_COVERAGE')
    page_size = 1 << shift
    require(pages == (limit + page_size - 1) // page_size and ident == 88
            and ident < hashes <= ident + 256 and hashes + pages * width == length,
            'LINK_CODEDIRECTORY_TABLE')
    require(cd[ident:hashes] == identifier.encode('ascii') + b'\0', 'LINK_CODEDIRECTORY_IDENTIFIER')
    code = memoryview(data)
    for page in range(pages):
        start = page * page_size
        actual = hashlib.sha256(code[start:min(start + page_size, limit)]).digest()
        at = hashes + page * width
        require(cd[at:at + width] == actual, 'LINK_CODE_PAGE_HASH')
    return {'schema':'LINKER_AD_HOC_SIGNATURE/1', 'identifier':identifier, 'flags':flags,
            'code_directory_sha256':sha(cd), 'offset':offset, 'extent':extent,
            'code_limit':limit, 'page_size':page_size, 'verified_pages':pages,
            'cms_slots':0, 'minimum_os':build[0], 'sdk':build[1], 'tool_ld':build[2]}
