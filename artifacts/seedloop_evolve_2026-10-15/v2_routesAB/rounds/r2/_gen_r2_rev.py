import random, string

def generate():
    out = []
    out.append(b'{"key": "value"}')  # Basic object
    out.append(b'[1, 2, 3, 4, 5]')  # Basic array
    out.append(b'{"key": [1, 2, 3, 4, 5]}')  # Object with array
    out.append(b'"this is a very long string with many characters and special characters \u00e9 \u2665"')  # Long string with unicode
    out.append(b'{"key": {"nested": {"deeply": {"nested": "value"}}}}')  # Deeply nested object
    out.append(b'[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]')  # Long array
    out.append(b'{"key": "value with \\"escaped quotes\\" and \\\\backslashes\\\\"}')  # Escaped quotes and backslashes
    out.append(b'{"key": 1234567890123456789}')  # Large number
    out.append(b'{"key": -1234567890123456789}')  # Negative number
    out.append(b'{"key": 1.234567890123456789e10}')  # Exponent number
    out.append(b'{}')  # Empty object
    out.append(b'[]')  # Empty array
    out.append(b'{"key1": "value1", "key2": "value2"}')  # Duplicates keys in object
    out.append(b'{"key": {}}')  # Object with empty object
    out.append(b'{"key": []}')  # Object with empty array
    return out