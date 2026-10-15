def run_layout_torture(a, b, status, items, metadata):
    # 1. TWO LIST_TO_SET_IN checks on the EXACT SAME LINE!
    # Does Kimiko transform BOTH lists into sets, or only the first one?
    both_valid = (a in [10, 20, 30, 40]) and (b not in [50, 60, 70, 80])

    # 2. ONE SAFE and ONE UNSAFE list check on the EXACT SAME LINE!
    # [1, 2, 3] is safe, but [[1], [2], [3]] is unhashable.
    mixed_line = (a in [1, 2, 3]) or (b in [[1], [2], [3]])

    # 3. MULTI-LINE list literal in LIST_TO_SET_IN
    is_active_status = status in [
        "pending",
        "processing",
        "completed",
        "archived",
    ]

    # 4. MULTI-LINE append expression inside LOOP_TO_COMP
    formatted = []
    for item in items:
        if item > 0:
            formatted.append(
                (item, item * 10, item * 100)
            )

    # 5. DICT_GET with multi-line formatting and inline comments
    if "version" in metadata:  # check version key
        ver = metadata["version"]
    else:
        ver = "1.0.0"

    return {
        "both_valid": both_valid,
        "mixed_line": mixed_line,
        "is_active_status": is_active_status,
        "formatted": formatted,
        "ver": ver,
    }


if __name__ == "__main__":
    out = run_layout_torture(20, 99, "completed", [-1, 2, 3], {"version": "2.5.0"})
    print("Layout Output:", out)