# -*- coding: utf-8 -*-
# torture_encoding.py - Encoding Nightmare Tests

# 1. SAFE: Dict with emoji keys (string literals)
emoji_config = {"🚀": "rocket", "🎯": "target", "🔥": "fire"}
if "🚀" in emoji_config:
    launch = emoji_config["🚀"]
else:
    launch = "🛑"

# 2. SAFE: List with multi-byte Unicode characters
unicode_items = ["café", "naïve", "résumé", "🎉", "🦄"]
if "🎉" in unicode_items:
    party = True
else:
    party = False

# 3. SAFE: Loop with Unicode variable names and string literals
processed = []
for item in ["café", "résumé", "naïve"]:
    processed.append(item.upper())

# 4. UNSAFE: List with unhashable elements containing Unicode
# (inner lists are unhashable regardless of encoding)
if "test" in [["café", "naïve"], ["résumé", "🎉"], ["🦄", "🔥"]]:
    pass

# 5. SAFE: Dict.get with Unicode key
unicode_dict = {"café": "coffee", "naïve": "innocent"}
if "café" in unicode_dict:
    translation = unicode_dict["café"]
else:
    translation = "unknown"

# 6. SAFE: Multi-line string with Unicode
multiline_text = (
    "Line 1: café\n"
    "Line 2: naïve\n"
    "Line 3: résumé\n"
)

# 7. SAFE: Dict with mixed ASCII and Unicode keys
mixed_dict = {"key": "value", "clé": "valeur", "键": "值"}
if "clé" in mixed_dict:
    french_val = mixed_dict["clé"]
else:
    french_val = "default"

# 8. UNSAFE: Default expression with Unicode function call
if "key" in mixed_dict:
    val = mixed_dict["key"]
else:
    val = compute_unicode_default()

def compute_unicode_default():
    return "défaut"

# 9. SAFE: Set membership with Unicode strings (converted from list)
unicode_set_check = "🚀" in ["🚀", "🎯", "🔥"]

# 10. Edge case: String with combining characters
combining = "cafe\u0301"  # café with combining acute accent
if combining in ["café", "naïve"]:
    pass