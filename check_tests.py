import re

with open('tests/test_isolation_contracts.py') as f:
    source = f.read()

for pattern in ['empty.*path', 'path.*empty', 'argv.*count', 'MAX_ARG_COUNT', 'control.*char', 'char.*control']:
    matches = [(m.start(), source[max(0,m.start()-30):m.end()+30]) for m in re.finditer(pattern, source, re.IGNORECASE)]
    if matches:
        print(f'Pattern "{pattern}" found:')
        for pos, ctx in matches[:3]:
            print(f'  ...{ctx}...')
    else:
        print(f'Pattern "{pattern}" NOT FOUND')