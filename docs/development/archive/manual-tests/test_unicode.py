from kimiko.transformer import _byte_to_char_idx, _node_offsets
import ast

# Test Unicode byte offset conversion
line = "if 'é' in ['é']:"
print('Line:', repr(line))
print('Byte offset of é:', line.encode('utf-8').index('é'.encode('utf-8')))
print('Char offset:', _byte_to_char_idx(line, 7))

# Test with a real AST node
source = "if 'é' in ['é', 'ë', 'ê']:\n    pass\n"
tree = ast.parse(source)
for node in ast.walk(tree):
    if isinstance(node, ast.List):
        print('List node:', node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
        start, end = _node_offsets(source, node)
        print('Offsets:', start, end)
        print('Extracted:', repr(source[start:end]))