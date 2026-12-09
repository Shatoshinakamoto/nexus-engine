"""Task set for the EMB-9 / EMB-12 studies (scripts/research/emb12_study.py).

Purpose:
    Small, self-contained Python edit tasks. Each task gives one function, a plain-language change request and a
    test that passes only when the change is right (and the old behaviour is kept). 16 tasks are the kind a
    "cliche" (a named, parameterised edit pattern) can express; 8 are not, so a cliche library must fall back to a
    free-form edit for them. The split is fixed before any run so the library cannot be tuned to the results.

Security:
    Data only. The study runs each edited function in a separate `python3 -I` process with a timeout (CWE-94 is
    accepted for this offline study: the code comes from a local model working on these fixtures, never from the
    network, and runs in a throwaway temp folder).
"""

TASKS = [
    # ---- cliche-shaped (16) ----
    {"id": "t01", "func": "area", "src": "def area(radius):\n    return 3.14159 * radius * radius\n",
     "instr": "Make area return 0 when radius is None.",
     "test": "assert area(None) == 0\nassert abs(area(2) - 12.56636) < 1e-6"},
    {"id": "t02", "func": "greet", "src": "def greet(name):\n    return 'Hello, ' + name + '!'\n",
     "instr": "Remove leading and trailing whitespace from name before using it.",
     "test": "assert greet('  Ann ') == 'Hello, Ann!'\nassert greet('Bo') == 'Hello, Bo!'"},
    {"id": "t03", "func": "set_volume", "src": "def set_volume(level):\n    return {'volume': level}\n",
     "instr": "Keep level between 0 and 100: values below 0 become 0 and above 100 become 100.",
     "test": "assert set_volume(-5) == {'volume': 0}\nassert set_volume(150) == {'volume': 100}\nassert set_volume(42) == {'volume': 42}"},
    {"id": "t04", "func": "nth_item", "src": "def nth_item(items, n):\n    return items[n]\n",
     "instr": "Raise ValueError if n is not between 0 and len(items) - 1.",
     "test": "assert nth_item([1, 2, 3], 1) == 2\nfor bad in (-1, 3):\n    try:\n        nth_item([1, 2, 3], bad)\n        raise SystemExit('no error')\n    except ValueError:\n        pass"},
    {"id": "t05", "func": "fib", "src": "def fib(n):\n    if n < 2:\n        return n\n    return fib(n - 1) + fib(n - 2)\n",
     "instr": "Cache the results of fib so fib(200) returns quickly.",
     "test": "assert fib(10) == 55\nassert fib(200) == 280571172992510140037611932413038677189525"},
    {"id": "t06", "func": "word_count", "src": "def word_count(text):\n    return len(text.split())\n",
     "instr": "Raise TypeError if text is not a str.",
     "test": "assert word_count('a b c') == 3\ntry:\n    word_count(5)\n    raise SystemExit('no error')\nexcept TypeError:\n    pass"},
    {"id": "t07", "func": "average", "src": "def average(values):\n    return sum(values) / len(values)\n",
     "instr": "Raise ValueError when values is empty.",
     "test": "assert average([2, 4]) == 3\ntry:\n    average([])\n    raise SystemExit('no error')\nexcept ValueError:\n    pass"},
    {"id": "t08", "func": "is_admin", "src": "def is_admin(role):\n    return role == 'admin'\n",
     "instr": "Compare role case-insensitively (so 'ADMIN' counts).",
     "test": "assert is_admin('ADMIN')\nassert is_admin('admin')\nassert not is_admin('user')"},
    {"id": "t09", "func": "total", "src": "def total(prices):\n    return sum(prices)\n",
     "instr": "Return 0 when prices is None.",
     "test": "assert total(None) == 0\nassert total([1, 2]) == 3"},
    {"id": "t10", "func": "tags_line", "src": "def tags_line(tags):\n    return ','.join(tags)\n",
     "instr": "Drop duplicate tags, keeping the first occurrence order.",
     "test": "assert tags_line(['a', 'b', 'a', 'c', 'b']) == 'a,b,c'"},
    {"id": "t11", "func": "add_item", "src": "def add_item(item, bucket=None):\n    bucket.append(item)\n    return bucket\n",
     "instr": "When bucket is None, start from a new empty list.",
     "test": "assert add_item(1) == [1]\nassert add_item(2) == [2]\nassert add_item(3, [0]) == [0, 3]"},
    {"id": "t12", "func": "percent", "src": "def percent(part, whole):\n    return 100 * part / whole\n",
     "instr": "Raise ValueError if whole is not between 1 and 1000000.",
     "test": "assert percent(1, 4) == 25\nfor bad in (0, 2000000):\n    try:\n        percent(1, bad)\n        raise SystemExit('no error')\n    except ValueError:\n        pass"},
    {"id": "t13", "func": "slug", "src": "def slug(title):\n    return title.replace(' ', '-')\n",
     "instr": "Make the slug lower case.",
     "test": "assert slug('Hello World') == 'hello-world'"},
    {"id": "t14", "func": "set_speed", "src": "def set_speed(rpm):\n    return 'speed=' + str(rpm)\n",
     "instr": "Limit rpm to the range 100 to 3000.",
     "test": "assert set_speed(50) == 'speed=100'\nassert set_speed(5000) == 'speed=3000'\nassert set_speed(900) == 'speed=900'"},
    {"id": "t15", "func": "first_line", "src": "def first_line(text):\n    return text.splitlines()[0]\n",
     "instr": "Raise ValueError when text is empty.",
     "test": "assert first_line('a\\nb') == 'a'\ntry:\n    first_line('')\n    raise SystemExit('no error')\nexcept ValueError:\n    pass"},
    {"id": "t16", "func": "price_label", "src": "def price_label(amount):\n    return f'${amount:.2f}'\n",
     "instr": "Raise TypeError if amount is not a float.",
     "test": "assert price_label(2.5) == '$2.50'\ntry:\n    price_label('2')\n    raise SystemExit('no error')\nexcept TypeError:\n    pass"},
    # ---- not cliche-shaped (8) ----
    {"id": "u01", "func": "total_with_tax", "src": "def total_with_tax(prices):\n    return sum(prices)\n",
     "instr": "Add 8 percent tax to the sum and round the result to 2 decimals.",
     "test": "assert total_with_tax([10, 5]) == 16.2"},
    {"id": "u02", "func": "top_scores", "src": "def top_scores(scores):\n    return sorted(scores)[:3]\n",
     "instr": "Return the three highest scores, highest first.",
     "test": "assert top_scores([5, 1, 9, 7, 3]) == [9, 7, 5]"},
    {"id": "u03", "func": "positives", "src": "def positives(nums):\n    return [n for n in nums]\n",
     "instr": "Keep only numbers greater than zero.",
     "test": "assert positives([-1, 0, 2, 3]) == [2, 3]"},
    {"id": "u04", "func": "initials", "src": "def initials(name):\n    return name[0]\n",
     "instr": "Return the first letter of every word, upper case, joined with no spaces.",
     "test": "assert initials('ada lovelace') == 'AL'\nassert initials('Grace Brewster Hopper') == 'GBH'"},
    {"id": "u05", "func": "count_vowels", "src": "def count_vowels(s):\n    return 0\n",
     "instr": "Count the vowels a, e, i, o, u in s, ignoring case.",
     "test": "assert count_vowels('Education') == 5\nassert count_vowels('xyz') == 0"},
    {"id": "u06", "func": "merge_counts", "src": "def merge_counts(a, b):\n    return a\n",
     "instr": "Return a new dict with the counts from both dicts added together per key; do not change a or b.",
     "test": "a = {'x': 1}\nb = {'x': 2, 'y': 3}\nassert merge_counts(a, b) == {'x': 3, 'y': 3}\nassert a == {'x': 1} and b == {'x': 2, 'y': 3}"},
    {"id": "u07", "func": "chunk", "src": "def chunk(items, size):\n    return [items]\n",
     "instr": "Split items into consecutive lists of length size (the last one may be shorter).",
     "test": "assert chunk([1, 2, 3, 4, 5], 2) == [[1, 2], [3, 4], [5]]\nassert chunk([], 3) == []"},
    {"id": "u08", "func": "parse_kv", "src": "def parse_kv(line):\n    return {}\n",
     "instr": "Parse 'k1=v1;k2=v2' into a dict of strings, ignoring empty parts and spaces around keys and values.",
     "test": "assert parse_kv('a=1; b = 2;;') == {'a': '1', 'b': '2'}"},
]
