import random, string

def generate():
    out = []
    out.append(b'{"key": "value"}')  # Basic object
    out.append(b'[1, 2, 3]')        # Basic array
    out.append(b'{"key": {"nested": "object"}}')  # Nested object
    out.append(b'[{"key": "value"}, {"key2": "value2"}]')  # Array of objects
    out.append(b'{"key": [1, 2, 3]}')  # Object with array value
    out.append(b'["string with spaces"]')  # String with spaces
    out.append(b'{"key": "\\u0041\\u0042\\u0043"}')  # Unicode escape sequence
    out.append(b'{"key": "\\u0041\\u0042\\u0043\\u0044"}')  # Long string
    out.append(b'{"key": "\\u0041\\u0042\\u0043\\u0044\\u0045"}')  # More unicode
    out.append(b'{"key": "-1234567890"}')  # Large negative number
    out.append(b'{"key": "-0.12345678901234567890"}')  # Small negative float
    out.append(b'{"key": "12345678901234567890"}')  # Large positive number
    out.append(b'{"key": "\\u0022"}')  # Escaped double quote
    out.append(b'{"key": "\\u005c"}')  # Escaped backslash
    return out