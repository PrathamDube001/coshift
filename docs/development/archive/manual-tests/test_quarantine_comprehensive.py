"""Comprehensive quarantine enforcement test for all 7 rules through all entry points."""
from kimiko.transformer import CodeTransformer
from kimiko.analyzer import CodeAnalyzer
from kimiko.verifier import EquivalenceVerifier
from kimiko.models import RuleID, PolicyStatus, OptimizationProposal, VerificationMode
from kimiko.policy import RulePolicy, PolicyViolation

# Test sources for each rule
SOURCES = {
    RuleID.LOOP_TO_COMP: "result = []\nfor x in items:\n    result.append(x * 2)",
    RuleID.DICT_GET: "if key in d:\n    val = d[key]\nelse:\n    val = 0",
    RuleID.LIST_TO_SET_IN: "if x in [1, 2, 3]:\n    pass",
    RuleID.SET_COMP: "s = set()\nfor x in items:\n    s.add(x)",
    RuleID.DICT_COMP: "d = {}\nfor k, v in items:\n    d[k] = v",
    RuleID.ANY_ALL_LOOP: "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
    RuleID.IDENTITY_COMPARE: "if x == None:\n    pass",
}

TRANSFORMED = {
    RuleID.LOOP_TO_COMP: "result = [x * 2 for x in items]",
    RuleID.DICT_GET: "val = d.get(key, 0)",
    RuleID.LIST_TO_SET_IN: "if x in {1, 2, 3}:\n    pass",
    RuleID.SET_COMP: "s = {x for x in items}",
    RuleID.DICT_COMP: "d = {k: v for k, v in items}",
    RuleID.ANY_ALL_LOOP: "found = any(x > 0 for x in items)",
    RuleID.IDENTITY_COMPARE: "if x is None:\n    pass",
}

transformer = CodeTransformer()
verifier = EquivalenceVerifier()
policy = RulePolicy.default()

print("=" * 60)
print("QUARANTINE ENFORCEMENT TEST")
print("=" * 60)

for rule_id in RuleID:
    source = SOURCES[rule_id]
    transformed = TRANSFORMED[rule_id]
    
    print(f"\n--- {rule_id.value} ---")
    
    # 1. Find candidates
    candidates = CodeAnalyzer(source).find_candidates()
    rule_candidates = [c for c in candidates if c.rule_id is rule_id]
    if not rule_candidates:
        print(f"  WARNING: No candidate found for {rule_id.value}")
        continue
    candidate = rule_candidates[0]
    print(f"  Candidate found: lineno={candidate.lineno}")
    
    # 2. Policy evaluate_rule
    decision = policy.evaluate_rule(rule_id)
    print(f"  Policy evaluate_rule: {decision.status.value}")
    assert decision.status == PolicyStatus.RULE_QUARANTINED
    
    # 3. Policy evaluate_verification
    verif_decision = policy.evaluate_verification(rule_id)
    print(f"  Policy evaluate_verification: {verif_decision.status.value}")
    assert verif_decision.status == PolicyStatus.RULE_QUARANTINED
    
    # 4. Policy evaluate_application (with dummy proposal)
    proposal = OptimizationProposal(
        rule_id=rule_id,
        description="test",
        lineno=candidate.lineno,
        original_code=candidate.original_code,
        transformed_code=transformed,
        is_safe=True,
        hazards=[],
        verified=True,
        target_variable=candidate.target_variable,
        metadata=candidate.metadata,
        verification_mode=VerificationMode.STATIC,
    )
    app_decision = policy.evaluate_application(proposal)
    print(f"  Policy evaluate_application: {app_decision.status.value}")
    assert app_decision.status == PolicyStatus.RULE_QUARANTINED
    
    # 5. verify_candidate
    result = verifier.verify_candidate(candidate, source, transformed)
    print(f"  verify_candidate: verified={result.verified}, notes={result.notes[:50]}")
    assert result.verified is False
    assert "quarantined" in result.notes.lower()
    
    # 6. verify_proposal
    verified, notes = verifier.verify_proposal(proposal, source_code=source)
    print(f"  verify_proposal: verified={verified}, notes={notes[:50]}")
    assert verified is False
    assert "quarantined" in notes.lower()
    
    # 7. transform_candidate
    try:
        result = transformer.transform_candidate(candidate, source_code=source)
        print(f"  transform_candidate: FAIL - should have raised PolicyViolation, got: {result}")
        assert False
    except PolicyViolation as e:
        print(f"  transform_candidate: PolicyViolation - {e.decision.status.value}")
        assert e.decision.status == PolicyStatus.RULE_QUARANTINED
    
    # 8. transform_source
    result = transformer.transform_source(source)
    print(f"  transform_source: safe_proposals={len(result.safe_proposals)}")
    assert len(result.safe_proposals) == 0
    rule_proposals = [p for p in result.proposals if p.rule_id is rule_id]
    assert len(rule_proposals) == 1
    assert rule_proposals[0].policy_status == PolicyStatus.RULE_QUARANTINED
    assert rule_proposals[0].verified is False
    assert rule_proposals[0].evidence is None
    assert rule_proposals[0].is_applicable is False

print("\n" + "=" * 60)
print("ALL QUARANTINE TESTS PASSED")
print("=" * 60)