import random, string

def generate():
    out = []
    out.append(b'{"name":"alice","age":30}')
    out.append(b'[1, 2, [3, [4, [5]]]]')
    out.append(b'{"key":"value with\u0020space"}')
    out.append(b'["a", "b", "c", ["d", "e", "f"]]')
    out.append(b'{"nested":{"level1":{"level2":{"level3":1}}}}')
    out.append(b'[1.5e10, -1.5e10, 1.5e-10]')
    out.append(b'{"long": "this is a very long string that exceeds 200 characters and contains \\"quotes\\"" * 10}')
    out.append(b'{"unicode": "\u00e9"}')
    out.append(b'[[], [1, 2], [3, [4, [5]]]]')
    out.append(b'{"key1":"value1", "key2":"value2"}')
    out.append(b'{"key":"value with\u0020space", "key":"value"}')
    out.append(b'{"key":"value\nwith\nnewline"}')
    out.append(b'{"key":"value\twith\ttab"}')
    out.append(b'{"key":"value\\\"escaped\""}')
    out.append(b'{"key":12345678901234567890}')
    return out