"""Synthetic bounded literal-screen regression; contains no private binding."""
from tools.verify_release import literal_hits

def checks():
    selected={'synthetic_identity':b'private-example-identity-123'}
    return {
        'detect_embedded_literal':literal_hits(b'prefix private-example-identity-123 suffix',selected)==['synthetic_identity'],
        'unrelated_bytes_clean':literal_hits(b'ordinary public fixture',selected)==[],
        'empty_selection_is_not_comprehensive':literal_hits(b'arbitrary data',{})==[],
    }

if __name__=='__main__':
    import json
    result=checks();print(json.dumps(result));raise SystemExit(0 if all(result.values()) else 1)
