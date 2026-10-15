class DataProcessor:
    def run_semantic_torture(self, items, primary_cfg, backup_cfg, pair, tag):
        # ==============================================================
        # SAFE PATTERNS IN NESTED CONTEXTS (Kimiko SHOULD optimize all 4)
        # ==============================================================

        # 1. SAFE: Loop inside a try/except block (8-space indent)
        try:
            clean_ids = []
            for raw in items:
                if raw is not None:
                    clean_ids.append( int(raw) )
        except ValueError:
            clean_ids = []

        # 2. SAFE: Dict lookup with integer constant key
        if 404 in primary_cfg:
            error_msg = primary_cfg[404]
        else:
            error_msg = "Not Found"

        # 3. SAFE: Membership check with nested hashable tuples
        is_origin_neighbor = pair in [(0, 0), (0, 1), (1, 0), (1, 1)]

        # 4. SAFE: Reuse of a loop variable name in TWO separate safe loops
        first_pass = []
        for temp in items:
            first_pass.append(temp * 2)

        second_pass = []
        for temp in first_pass:
            second_pass.append(temp + 1)

        # ==============================================================
        # TRICKY SEMANTIC TRAPS & DECOYS (Kimiko MUST NOT touch these 6)
        # ==============================================================

        # 5. TRAP (UNHASHABLE_ELEMENT): Tuple containing a mutable list!
        # A naive check sees an ast.Tuple and assumes it is hashable,
        # but (1, [2]) raises TypeError: unhashable type: 'list' at runtime!
        is_bad_tuple = pair in [(1, [2]), (3, [4]), (5, [6])]

        # 6. TRAP (SCOPE_LEAK inside a nested lambda/closure):
        # 'leaked_var' is not read directly in a print(), it is read inside
        # a lambda defined AFTER the loop!
        scaled = []
        for leaked_var in items:
            scaled.append(leaked_var * 10)
        get_last = lambda: leaked_var

        # 7. DECOY DICT_GET: Key in 'if' ("host") != key in subscript ("port")
        # Must NOT become primary_cfg.get("host", 8080)
        if "host" in primary_cfg:
            port = primary_cfg["port"]
        else:
            port = 8080

        # 8. DECOY DICT_GET: Dict in 'if' (primary_cfg) != dict in subscript (backup_cfg)
        if "mode" in primary_cfg:
            mode = backup_cfg["mode"]
        else:
            mode = "standard"

        # 9. TRAP (SELF_REFERENCE in iterable):
        # Iterating over a slice of the target list itself
        mirror = []
        for x in mirror:
            mirror.append(x)

        # 10. TRAP (EAGER_EVALUATION_HAZARD with ZeroDivision / subscript risk):
        # Default accesses backup_cfg["fallback"], which could raise KeyError
        # if evaluated eagerly when "mode" IS in primary_cfg!
        if "mode" in primary_cfg:
            active_mode = primary_cfg["mode"]
        else:
            active_mode = backup_cfg["missing_key_risk"]

        return {
            "clean_ids": clean_ids,
            "error_msg": error_msg,
            "is_origin_neighbor": is_origin_neighbor,
            "second_pass": second_pass,
            "is_bad_tuple": is_bad_tuple,
            "last_from_lambda": get_last(),
            "port": port,
            "mode": mode,
            "mirror": mirror,
            "active_mode": active_mode,
        }


if __name__ == "__main__":
    proc = DataProcessor()
    p_cfg = {404: "Custom 404", "host": "localhost", "port": 9000, "mode": "fast"}
    b_cfg = {"mode": "backup_fast"}
    res = proc.run_semantic_torture([1, 2, 3], p_cfg, b_cfg, (0, 1), "v1")
    print("Semantics Output:", res)