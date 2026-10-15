"""Tests for kimiko.verifier module."""

import pytest
from kimiko.verifier import EquivalenceVerifier
from kimiko.analyzer import CodeAnalyzer
from kimiko.safety import SafetyAnalyzer
from kimiko.transformer import CodeTransformer
from kimiko.models import (
    OptimizationProposal,
    RuleID,
    SafetyHazard,
)


class TestEquivalenceVerifier:
    """Tests for EquivalenceVerifier."""

    def setup_method(self):
        self.verifier = EquivalenceVerifier()
        self.analyzer = CodeAnalyzer("")
        self.safety = SafetyAnalyzer()
        self.transformer = CodeTransformer()

    def _create_proposal(self, source: str, rule_id: RuleID, target_var: str) -> OptimizationProposal:
        """Helper to create a proposal from source code."""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        candidate = candidates[0]
        hazards = self.safety.check_candidate(candidate)

        if hazards:
            return OptimizationProposal(
                rule_id=rule_id,
                description=f"Optimize {rule_id.value}",
                lineno=candidate.lineno,
                original_code=candidate.original_code,
                transformed_code=candidate.original_code,
                is_safe=False,
                hazards=hazards,
                verified=False,
                target_variable=target_var,
            )

        transformed_code = self.transformer.transform_candidate(candidate)
        return OptimizationProposal(
            rule_id=rule_id,
            description=f"Optimize {rule_id.value}",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code=transformed_code,
            is_safe=True,
            hazards=[],
            verified=False,
            target_variable=target_var,
            metadata=candidate.metadata,
        )


class TestVerifyProposalLoopToComp(TestEquivalenceVerifier):
    """Tests for LOOP_TO_COMP verification."""

    def test_valid_loop_to_comp(self):
        """Test valid loop to comprehension passes verification."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = self._create_proposal(source, RuleID.LOOP_TO_COMP, "result")

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is True
        assert "passed" in notes.lower()

    def test_loop_to_comp_with_if_filter(self):
        """Test loop with if filter passes verification."""
        source = "result = []\nfor x in items:\n    if x > 0:\n        result.append(x * 2)"
        proposal = self._create_proposal(source, RuleID.LOOP_TO_COMP, "result")

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is True

    def test_tampered_target_variable(self):
        """Test tampered target variable is rejected."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = self._create_proposal(source, RuleID.LOOP_TO_COMP, "result")
        # Tamper with target variable
        proposal.transformed_code = "other = [x * 2 for x in items]"

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False
        assert "mismatch" in notes.lower()

    def test_invalid_syntax_transformed(self):
        """Test invalid syntax in transformed code is rejected."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = self._create_proposal(source, RuleID.LOOP_TO_COMP, "result")
        proposal.transformed_code = "result = [x * 2 for x in items"  # Missing ]

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False
        assert "syntax" in notes.lower() or "compilation" in notes.lower()

    def test_unsafe_proposal_rejected(self):
        """Test that unsafe proposal is rejected."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x)",
            transformed_code="result = [x for x in items]",
            is_safe=False,
            hazards=[SafetyHazard("SCOPE_LEAK", "test", 1)],
        )

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False
        assert "unsafe" in notes.lower()


class TestVerifyProposalDictGet(TestEquivalenceVerifier):
    """Tests for DICT_GET verification."""

    def test_valid_dict_get(self):
        """Test valid dict.get passes verification."""
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        proposal = self._create_proposal(source, RuleID.DICT_GET, "val")

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is True
        assert "passed" in notes.lower()

    def test_tampered_default_value(self):
        """Test tampered default value is rejected."""
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        proposal = self._create_proposal(source, RuleID.DICT_GET, "val")
        # Tamper with default
        proposal.transformed_code = "val = d.get(key, 999)"

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False

    def test_tampered_key(self):
        """Test tampered key is rejected."""
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        proposal = self._create_proposal(source, RuleID.DICT_GET, "val")
        # Tamper with key
        proposal.transformed_code = "val = d.get(other_key, 0)"

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False

    def test_tampered_target_variable(self):
        """Test tampered target variable is rejected."""
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        proposal = self._create_proposal(source, RuleID.DICT_GET, "val")
        proposal.transformed_code = "other = d.get(key, 0)"

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False


class TestVerifyProposalListToSetIn(TestEquivalenceVerifier):
    """Tests for LIST_TO_SET_IN verification."""

    def test_valid_list_to_set_in(self):
        """Test valid list to set passes verification."""
        source = "x in [1, 2, 3]"
        proposal = self._create_proposal(source, RuleID.LIST_TO_SET_IN, "")

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is True
        assert "passed" in notes.lower()

    def test_list_to_set_in_not_in(self):
        """Test not in variant passes verification."""
        source = "x not in [1, 2, 3]"
        proposal = self._create_proposal(source, RuleID.LIST_TO_SET_IN, "")

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is True

    def test_missing_element_in_set(self):
        """Test missing element in set is rejected."""
        source = "x in [1, 2, 3]"
        proposal = self._create_proposal(source, RuleID.LIST_TO_SET_IN, "")
        # Tamper: missing element 3
        proposal.transformed_code = "x in {1, 2}"

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False
        assert "don't match" in notes.lower() or "match" in notes.lower()

    def test_extra_element_in_set(self):
        """Test extra element in set is rejected."""
        source = "x in [1, 2, 3]"
        proposal = self._create_proposal(source, RuleID.LIST_TO_SET_IN, "")
        # Tamper: extra element 4
        proposal.transformed_code = "x in {1, 2, 3, 4}"

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False

    def test_invalid_syntax_transformed(self):
        """Test invalid syntax in transformed code is rejected."""
        source = "x in [1, 2, 3]"
        proposal = self._create_proposal(source, RuleID.LIST_TO_SET_IN, "")
        proposal.transformed_code = "x in {1, 2, 3"  # Missing }

        verified, notes = self.verifier.verify_proposal(proposal)
        assert verified is False


class TestVerifySnippetEquivalence(TestEquivalenceVerifier):
    """Tests for verify_snippet_equivalence."""

    def test_matching_outputs(self):
        """Test matching outputs pass."""
        original = "result = x * 2"
        transformed = "result = x + x"
        contexts = [{"x": 5}, {"x": 0}, {"x": -3}]

        verified, notes = self.verifier.verify_snippet_equivalence(
            original, transformed, contexts, target_vars=["result"]
        )
        assert verified is True

    def test_mismatched_outputs(self):
        """Test mismatched outputs fail."""
        original = "result = x * 2"
        transformed = "result = x * 3"
        contexts = [{"x": 5}]

        verified, notes = self.verifier.verify_snippet_equivalence(
            original, transformed, contexts, target_vars=["result"]
        )
        assert verified is False

    def test_matching_exceptions(self):
        """Test matching exceptions pass."""
        original = "result = 1 / x"
        transformed = "result = 1 / x"
        contexts = [{"x": 0}]

        verified, notes = self.verifier.verify_snippet_equivalence(
            original, transformed, contexts, target_vars=["result"]
        )
        assert verified is True

    def test_mismatched_exceptions(self):
        """Test mismatched exceptions fail."""
        original = "result = 1 / x"
        transformed = "result = x"  # No exception
        contexts = [{"x": 0}]

        verified, notes = self.verifier.verify_snippet_equivalence(
            original, transformed, contexts, target_vars=["result"]
        )
        assert verified is False

    def test_no_target_vars_compares_all(self):
        """Test comparison of all variables when target_vars not specified."""
        original = "a = 1\nb = 2"
        transformed = "a = 1\nb = 3"  # Different b
        contexts = [{}]

        verified, notes = self.verifier.verify_snippet_equivalence(
            original, transformed, contexts, target_vars=None
        )
        assert verified is False


class TestTransformerIntegration(TestEquivalenceVerifier):
    """Integration tests for transformer with verifier."""

    def test_safe_loop_verified_and_transformed(self):
        """Test safe loop gets verified and transformed."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        assert len(result.proposals) == 1
        prop = result.proposals[0]
        assert prop.is_safe is True
        assert prop.verified is True
        assert "result = [x * 2 for x in items]" in result.transformed_source

    def test_safe_dict_get_verified_and_transformed(self):
        """Test safe dict.get gets verified and transformed."""
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        assert len(result.proposals) == 1
        prop = result.proposals[0]
        assert prop.is_safe is True
        assert prop.verified is True
        assert "val = d.get(key, 0)" in result.transformed_source

    def test_safe_list_to_set_verified_and_transformed(self):
        """Test safe list to set gets verified and transformed."""
        source = "if x in [1, 2, 3]:\n    pass"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        assert len(result.proposals) == 1
        prop = result.proposals[0]
        assert prop.is_safe is True
        assert prop.verified is True
        assert "x in {1, 2, 3}" in result.transformed_source

    def test_unsafe_not_transformed(self):
        """Test unsafe code is not transformed."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        assert len(result.proposals) == 1
        prop = result.proposals[0]
        assert prop.is_safe is False
        assert prop.verified is False
        assert result.transformed_source == source

    def test_mixed_safe_and_unsafe(self):
        """Test mixed safe and unsafe only transforms safe ones."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)\nresult2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        assert len(result.proposals) == 2
        assert result.proposals[0].is_safe is True
        assert result.proposals[0].verified is True
        assert result.proposals[1].is_safe is False
        assert result.proposals[1].verified is False
        # First loop transformed
        assert "result = [x * 2 for x in items]" in result.transformed_source
        # Second loop unchanged
        assert "for y in items:" in result.transformed_source

    def test_verification_notes_populated(self):
        """Test verification notes are populated."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        prop = result.proposals[0]
        assert prop.verification_notes != ""
        assert prop.verification_notes != "Pending verification"

    def test_blocked_proposal_notes(self):
        """Test blocked proposals have correct notes."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        prop = result.proposals[0]
        assert "Blocked by SafetyAnalyzer" in prop.verification_notes


class TestTransformerRollback(TestEquivalenceVerifier):
    """Tests for rollback behavior when verification fails."""

    def test_verification_failure_rolls_back(self, monkeypatch):
        """Test that verification failure rolls back transformation."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"

        # Create a transformer and monkey-patch verifier to fail
        transformer = CodeTransformer()
        original_verify = transformer.verifier.verify_proposal

        def failing_verify(proposal):
            return False, "Forced verification failure"

        monkeypatch.setattr(transformer.verifier, "verify_proposal", failing_verify)

        result = transformer.transform_source(source)

        # Proposal should be safe but not verified
        prop = result.proposals[0]
        assert prop.is_safe is True
        assert prop.verified is False
        # Source should be unchanged (rolled back)
        assert result.transformed_source == source


class TestEndToEndRuntimeEquivalence(TestEquivalenceVerifier):
    """End-to-end tests verifying runtime equivalence."""

    def test_loop_comp_runtime(self):
        """Test loop to comprehension runtime equivalence."""
        source = "items = [1, 2, 3, 4, 5]\nresult = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_ns = {}
        exec(source, orig_ns)
        trans_ns = {}
        exec(result.transformed_source, trans_ns)

        # Compare relevant variables (ignore leaked x)
        assert orig_ns["result"] == trans_ns["result"]
        assert orig_ns["items"] == trans_ns["items"]

    def test_dict_get_runtime(self):
        """Test dict.get runtime equivalence."""
        source = "d = {'a': 1, 'b': 2}\nkey = 'a'\nif key in d:\n    val = d[key]\nelse:\n    val = 0"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_ns = {}
        exec(source, orig_ns)
        trans_ns = {}
        exec(result.transformed_source, trans_ns)

        assert orig_ns["val"] == trans_ns["val"]

    def test_dict_get_missing_key_runtime(self):
        """Test dict.get missing key runtime equivalence."""
        source = "d = {'a': 1}\nkey = 'b'\nif key in d:\n    val = d[key]\nelse:\n    val = 0"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_ns = {}
        exec(source, orig_ns)
        trans_ns = {}
        exec(result.transformed_source, trans_ns)

        assert orig_ns["val"] == trans_ns["val"]

    def test_list_to_set_runtime(self):
        """Test list to set runtime equivalence."""
        source = "x = 2\nif x in [1, 2, 3]:\n    result = True\nelse:\n    result = False"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_ns = {}
        exec(source, orig_ns)
        trans_ns = {}
        exec(result.transformed_source, trans_ns)

        assert orig_ns["result"] == trans_ns["result"]

    def test_multiple_transformations_runtime(self):
        """Test multiple transformations in one file."""
        source = "items = [1, 2, 3]\nresult = []\nfor x in items:\n    result.append(x * 2)\nd = {'a': 1}\nif 'a' in d:\n    val = d['a']\nelse:\n    val = 0\nif 2 in [1, 2, 3]:\n    found = True\nelse:\n    found = False"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_ns = {}
        exec(source, orig_ns)
        trans_ns = {}
        exec(result.transformed_source, trans_ns)

        assert orig_ns["result"] == trans_ns["result"]
        assert orig_ns["val"] == trans_ns["val"]
        assert orig_ns["found"] == trans_ns["found"]