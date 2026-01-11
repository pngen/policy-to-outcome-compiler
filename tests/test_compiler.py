import unittest
from poc_compiler.core.compiler import PolicyCompiler, CompilationStatus


class TestPolicyCompiler(unittest.TestCase):
    def setUp(self):
        self.compiler = PolicyCompiler()

    def test_empty_policy_fails(self):
        result = self.compiler.compile("")
        self.assertEqual(result.verdict, CompilationStatus.FAIL)
        self.assertTrue(len(result.failures) > 0)

    def test_modal_language_fails(self):
        # Test that modal language causes failure
        policy = "All actions should be logged."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.FAIL)
        self.assertTrue(len(result.failures) > 0)

    def test_missing_action_verb_fails(self):
        # Test that missing action verb causes failure
        policy = "The system must be secure."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.FAIL)
        self.assertTrue(len(result.failures) > 0)

    def test_multiple_actions_without_ordering_fails(self):
        # Test that ambiguous multi-action clauses fail
        policy = "Log all actions and audit them."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.FAIL)
        self.assertTrue(len(result.failures) > 0)

    def test_single_clause_compiles(self):
        policy = "All actions must be logged by SYSTEM."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.PASS)
        self.assertEqual(len(result.intent_normalization.clauses), 1)
        self.assertEqual(len(result.dio_invariants), 1)
        self.assertEqual(len(result.zt_authority_graph), 1)
        self.assertEqual(len(result.icae_constraints), 0)  # No cost mentioned
        self.assertEqual(len(result.traceability_map), 1)

    def test_multiple_clauses_compiles(self):
        policy = "All actions must be logged by SYSTEM. No unauthorized access allowed by USER."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.PASS)
        self.assertEqual(len(result.intent_normalization.clauses), 2)
        self.assertEqual(len(result.dio_invariants), 2)
        self.assertEqual(len(result.zt_authority_graph), 2)
        self.assertEqual(len(result.icae_constraints), 0)
        self.assertEqual(len(result.traceability_map), 2)

    def test_assumptions_and_exclusions_parsed(self):
        policy = "Assumes network is secure. All actions must be logged by SYSTEM. Except for testing."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.PASS)
        self.assertEqual(len(result.intent_normalization.assumptions), 1)
        self.assertEqual(len(result.intent_normalization.exclusions), 1)

    def test_cost_clause_compiles(self):
        policy = "All actions must be logged by SYSTEM. Cost of logging cannot exceed 1000 USD per month."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.PASS)
        # Should have cost constraint now
        self.assertEqual(len(result.icae_constraints), 1)

    def test_missing_principal_fails(self):
        policy = "All actions must be logged."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.FAIL)
        self.assertTrue(len(result.failures) > 0)

    def test_cost_mention_without_explicit_unit_fails(self):
        # Test that missing explicit unit causes failure
        policy = "All actions must be logged by SYSTEM. Cost of logging cannot exceed $1000 per month."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.FAIL)
        self.assertTrue(len(result.failures) > 0)

    def test_cost_mention_with_explicit_unit_passes(self):
        # Test that explicit unit passes
        policy = "All actions must be logged by SYSTEM. Cost of logging cannot exceed 1000 USD per month."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.PASS)
        self.assertEqual(len(result.icae_constraints), 1)

    def test_clause_exact_traceability(self):
        policy = "All actions must be logged by SYSTEM. No unauthorized access allowed by USER."
        result = self.compiler.compile(policy)
        self.assertEqual(result.verdict, CompilationStatus.PASS)
        
        # Check that traceability is clause-specific
        self.assertEqual(len(result.traceability_map), 2)
        self.assertEqual(result.traceability_map[0].clause_id, "clause_0")
        self.assertEqual(result.traceability_map[1].clause_id, "clause_1")
        self.assertEqual(len(result.traceability_map[0].authority_ids), 1)
        self.assertEqual(len(result.traceability_map[1].authority_ids), 1)
        
        # Verify that artifacts are properly mapped to their clauses
        # Clause 0 should have its own invariant and authority, not clause 1's
        self.assertIn("dio_0", result.traceability_map[0].invariant_ids)
        self.assertNotIn("dio_1", result.traceability_map[0].invariant_ids)
        
        # Clause 1 should have its own invariant and authority, not clause 0's
        self.assertIn("dio_1", result.traceability_map[1].invariant_ids)
        self.assertNotIn("dio_0", result.traceability_map[1].invariant_ids)


if __name__ == '__main__':
    unittest.main()