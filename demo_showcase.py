def compute_expensive_fallback():
    print("[SIDE EFFECT] compute_expensive_fallback() was called!")
    return "fallback-token-999"


def analyze_user_session(numbers, config, role, matrix_row):
    # =================================-------------------------
    # PART A: SAFE OPTIMIZATIONS (Kimiko SHOULD transform all 4)
    # =================================-------------------------

    # 1. SAFE LOOP_TO_COMP (Simple loop)
    squares = [n * n for n in numbers]

    # 2. SAFE LOOP_TO_COMP (Filtered loop)
    positive_doubled = [num * 2 for num in numbers if num > 0]

    # 3. SAFE DICT_GET (Constant default, simple key & dict)
    timeout = config.get('timeout', 30)

    # 4. SAFE LIST_TO_SET_IN (Hashable constants >= 3 items)
    is_privileged = role in {'admin', 'owner', 'moderator', 'security'}

    # =================================-------------------------
    # PART B: UNSAFE PATTERNS (Kimiko MUST BLOCK all 4)
    # =================================-------------------------

    # 5. UNSAFE LOOP_TO_COMP -> Hazard: SCOPE_LEAK
    # 'last_val' is read after the loop finishes!
    # A list comprehension would hide 'last_val' in its own local scope.
    processed = []
    for last_val in numbers:
        processed.append(last_val + 1)
    final_seen = last_val

    # 6. UNSAFE LOOP_TO_COMP -> Hazard: SELF_REFERENCE
    # 'unique_items' is read inside the loop while being built!
    unique_items = []
    for item in numbers:
        if item not in unique_items:
            unique_items.append(item)

    # 7. UNSAFE DICT_GET -> Hazard: EAGER_EVALUATION_HAZARD
    # Converting to config.get("token", compute_expensive_fallback()) would
    # call compute_expensive_fallback() even when "token" IS in config!
    if "token" in config:
        token = config["token"]
    else:
        token = compute_expensive_fallback()

    # 8. UNSAFE LIST_TO_SET_IN -> Hazard: UNHASHABLE_ELEMENT
    # Sub-lists cannot be placed inside a Python set literal (TypeError at runtime).
    has_special_row = matrix_row in [[1, 0], [0, 1], [1, 1]]

    return {
        "squares": squares,
        "positive_doubled": positive_doubled,
        "timeout": timeout,
        "is_privileged": is_privileged,
        "processed": processed,
        "final_seen": final_seen,
        "unique_items": unique_items,
        "token": token,
        "has_special_row": has_special_row,
    }


if __name__ == "__main__":
    sample_nums = [-2, 1, 2, 1, 5]
    sample_cfg = {"timeout": 120, "token": "secret-xyz"}
    output = analyze_user_session(sample_nums, sample_cfg, "admin", [1, 0])
    print("Program Output:", output)