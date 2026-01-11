"""
Policy-to-Outcome Compiler (POC) v1.0

Core compiler logic for translating policy into governance artifacts.
"""

from dataclasses import dataclass
from typing import List, Dict, Any, Optional
from enum import Enum
import re


class CompilationStatus(Enum):
    PASS = "PASS"
    FAIL = "FAIL"


@dataclass
class IntentNormalization:
    """Normalized policy intent."""
    clauses: List[str]
    assumptions: List[str]
    exclusions: List[str]


@dataclass
class DIOInvariant:
    """Deterministic Input-Output invariant."""
    id: str
    description: str
    failure_signal: str


@dataclass
class ZTAuthority:
    """Zero-Trust Authority scope."""
    principal: str
    scope: str
    delegation_rules: List[str]
    revocation_triggers: List[str]


@dataclass
class ICAECostConstraint:
    """Immutable Cost Attribution constraint."""
    subject: str
    measurement_unit: str
    ceiling: Optional[float]
    externalities: List[str]


@dataclass
class TraceabilityEntry:
    """Clause-to-artifact mapping."""
    clause_id: str
    invariant_ids: List[str]
    authority_ids: List[str]
    cost_ids: List[str]


@dataclass
class CompilationResult:
    """Complete compilation output."""
    intent_normalization: IntentNormalization
    dio_invariants: List[DIOInvariant]
    zt_authority_graph: List[ZTAuthority]
    icae_constraints: List[ICAECostConstraint]
    traceability_map: List[TraceabilityEntry]
    verdict: CompilationStatus
    failures: List[str]


class PolicyCompiler:
    """Main compiler class for POC v1.0."""

    def __init__(self):
        self._policy_text = ""
        self._clauses = []
        self._assumptions = []
        self._exclusions = []

    def compile(self, policy_input: str) -> CompilationResult:
        """
        Compile policy input into governance artifacts.
        
        Args:
            policy_input: Raw policy text
            
        Returns:
            CompilationResult with all artifacts and verdict
        """
        self._policy_text = policy_input.strip()
        if not self._policy_text:
            return self._fail("Empty policy input")

        # Parse clauses
        self._clauses = self._parse_clauses(self._policy_text)
        if not self._clauses:
            return self._fail("No valid clauses found")

        # Normalize intent
        norm = self._normalize_intent()
        if norm is None:
            return self._fail("Failed to normalize intent")

        # Build artifact maps indexed by clause index
        dio_by_clause: Dict[int, List[DIOInvariant]] = {}
        auth_by_clause: Dict[int, List[ZTAuthority]] = {}
        cost_by_clause: Dict[int, List[ICAECostConstraint]] = {}
        
        # Initialize all clause indices
        for i in range(len(self._clauses)):
            dio_by_clause[i] = []
            auth_by_clause[i] = []
            cost_by_clause[i] = []

        # Compile artifacts - each step must be terminal
        self._compile_dio_invariants_with_indexing(
            self._clauses, dio_by_clause)
        zt_authority_graph, auth_failures = self._compile_zt_authority_with_indexing(
            self._clauses, auth_by_clause)
        icae_constraints, cost_failures = self._compile_icae_constraints_with_indexing(
            self._clauses, cost_by_clause)
        
        # Check for failures from authority or cost compilation
        if auth_failures:
            return self._fail("; ".join(auth_failures))
        if cost_failures:
            return self._fail("; ".join(cost_failures))

        # Flatten artifacts in clause order
        flattened_dio = []
        flattened_auth = []
        flattened_cost = []
        
        for i in range(len(self._clauses)):
            flattened_dio.extend(dio_by_clause[i])
            flattened_auth.extend(auth_by_clause[i])
            flattened_cost.extend(cost_by_clause[i])

        traceability_map = self._build_traceability_map(
            self._clauses,
            dio_by_clause,
            auth_by_clause,
            cost_by_clause
        )

        return CompilationResult(
            intent_normalization=norm,
            dio_invariants=flattened_dio,
            zt_authority_graph=flattened_auth,
            icae_constraints=flattened_cost,
            traceability_map=traceability_map,
            verdict=CompilationStatus.PASS,
            failures=[]
        )

    def _parse_clauses(self, text: str) -> List[str]:
        """Parse policy into clauses."""
        # Split by common clause delimiters
        clauses = re.split(r'\.(?=\s*\n|\s*$)', text)
        return [c.strip() for c in clauses if c.strip()]

    def _normalize_intent(self) -> Optional[IntentNormalization]:
        """Normalize policy intent with semantic validation."""
        # Check for modal/discretionary language
        modal_words = ["should", "may", "where reasonable", "as appropriate", "could"]
        for clause in self._clauses:
            clause_lower = clause.lower()
            if any(word in clause_lower for word in modal_words):
                return None  # Fail on modal language

        # Check for atomic clauses
        for clause in self._clauses:
            # Check for action verbs
            action_verbs = ["must", "shall", "require", "log", "audit", "record"]
            has_action = any(verb in clause.lower() for verb in action_verbs)
            if not has_action:
                return None  # Fail on missing action verb

        # Check for multiple actions without ordering
        for clause in self._clauses:
            if " and " in clause.lower() or " or " in clause.lower():
                # If there's an "and" or "or" that doesn't split cleanly, fail
                parts = re.split(r'\s+(?:and|or)\s+', clause)
                if len(parts) > 1:  # Fail on any multi-action clause without explicit ordering
                    return None

        self._assumptions = []
        self._exclusions = []

        # Extract assumptions and exclusions from clauses
        for clause in self._clauses:
            if "assumes" in clause.lower():
                self._assumptions.append(clause)
            elif "except" in clause.lower() or "exclude" in clause.lower():
                self._exclusions.append(clause)

        return IntentNormalization(
            clauses=self._clauses,
            assumptions=self._assumptions,
            exclusions=self._exclusions
        )

    def _compile_dio_invariants_with_indexing(self, clauses: List[str], 
                                            dio_by_clause: Dict[int, List[DIOInvariant]]) -> None:
        """Compile DIO invariants from clauses with indexing."""
        for i, clause in enumerate(clauses):
            invariant_id = f"dio_{i}"
            description = f"Enforce policy clause: {clause[:50]}..."
            failure_signal = f"VIOLATION_{invariant_id}"
            invariant = DIOInvariant(
                id=invariant_id,
                description=description,
                failure_signal=failure_signal
            )
            dio_by_clause[i].append(invariant)

    def _compile_zt_authority_with_indexing(self, clauses: List[str], 
                                          auth_by_clause: Dict[int, List[ZTAuthority]]) -> tuple[List[ZTAuthority], List[str]]:
        """Compile ZT authority scopes with explicit principal validation."""
        authorities = []
        failures = []
        
        for i, clause in enumerate(clauses):
            # Extract principal from clause - must be explicit
            principal = self._extract_principal(clause)
            if not principal:
                failures.append(f"Clause {i} missing explicit principal: '{clause}'")
                continue

            scope = f"scope_{i}"
            delegation_rules = [f"Allow delegation to {principal} for {clause[:30]}..."]
            revocation_triggers = [f"Revoke if policy changes for {clause[:30]}..."]
            authority = ZTAuthority(
                principal=principal,
                scope=scope,
                delegation_rules=delegation_rules,
                revocation_triggers=revocation_triggers
            )
            auth_by_clause[i].append(authority)
            authorities.append(authority)
        return authorities, failures

    def _extract_principal(self, clause: str) -> Optional[str]:
        """Extract explicit principal from clause."""
        # Conservative pattern matching for known principals using word boundaries
        principals = ["SYSTEM", "USER", "SERVICE"]
        clause_upper = clause.upper()
        
        for principal in principals:
            if re.search(rf'\b{principal}\b', clause_upper):
                return principal
                
        # If no explicit principal found, fail
        return None

    def _compile_icae_constraints_with_indexing(self, clauses: List[str], 
                                              cost_by_clause: Dict[int, List[ICAECostConstraint]]) -> tuple[List[ICAECostConstraint], List[str]]:
        """Compile ICAE cost constraints with conditional emission."""
        constraints = []
        failures = []
        cost_indicators = ["cost", "spend", "usage", "quota", "resource consumption", "externality"]
        
        for i, clause in enumerate(clauses):
            # Check if clause mentions cost-related terms
            clause_lower = clause.lower()
            has_cost_mention = any(indicator in clause_lower for indicator in cost_indicators)
            
            if not has_cost_mention:
                # No cost constraint needed for this clause - empty list is correct
                continue
                
            # If cost mentioned, validate that we can create a constraint
            subject = self._extract_subject(clause)
            if not subject:
                failures.append(f"Clause {i} mentions cost but no attribution subject found: '{clause}'")
                continue
            
            measurement_unit = self._extract_unit(clause)
            if not measurement_unit:
                failures.append(f"Clause {i} mentions cost but no explicit measurement unit found: '{clause}'")
                continue
                
            ceiling = None  # No ceiling by default
            externalities = [f"External cost from {clause[:30]}..."]
            
            constraint = ICAECostConstraint(
                subject=subject,
                measurement_unit=measurement_unit,
                ceiling=ceiling,
                externalities=externalities
            )
            cost_by_clause[i].append(constraint)
            constraints.append(constraint)
        return constraints, failures

    def _extract_subject(self, clause: str) -> Optional[str]:
        """Extract cost attribution subject from clause."""
        # Simple heuristic - look for nouns that might be subjects
        words = clause.split()
        for word in words:
            # Remove punctuation and check if it's likely a subject
            clean_word = re.sub(r'[^\w]', '', word)
            if len(clean_word) > 3 and not clean_word.lower() in ["cost", "spend", "usage", "quota"]:
                return clean_word
        return None

    def _extract_unit(self, clause: str) -> Optional[str]:
        """Extract measurement unit from clause."""
        # Look for explicit units (not currency symbols)
        # Only accept these as units if they are explicitly named
        explicit_units = ["USD", "EUR", "GBP", "tokens", "bytes", "requests", "hours"]
        clause_lower = clause.lower()
        
        for unit in explicit_units:
            if re.search(rf'\b{unit}\b', clause_lower):
                return unit
                
        # Do NOT accept currency symbols like $, € as units
        if any(symbol in clause for symbol in ["$", "€", "£", "¥"]):
            return None
            
        return None

    def _build_traceability_map(
        self,
        clauses: List[str],
        dio_by_clause: Dict[int, List[DIOInvariant]],
        auth_by_clause: Dict[int, List[ZTAuthority]],
        cost_by_clause: Dict[int, List[ICAECostConstraint]]
    ) -> List[TraceabilityEntry]:
        """Build clause-to-artifact traceability map with per-clause mapping."""
        entries = []

        for i in range(len(clauses)):
            entries.append(
                TraceabilityEntry(
                    clause_id=f"clause_{i}",
                    invariant_ids=[inv.id for inv in dio_by_clause[i]],
                    authority_ids=[auth.scope for auth in auth_by_clause[i]],
                    cost_ids=[cost.subject for cost in cost_by_clause[i]],
                )
            )

        return entries

    def _fail(self, reason: str) -> CompilationResult:
        """Return a failed compilation result."""
        return CompilationResult(
            intent_normalization=IntentNormalization([], [], []),
            dio_invariants=[],
            zt_authority_graph=[],
            icae_constraints=[],
            traceability_map=[],
            verdict=CompilationStatus.FAIL,
            failures=[reason]
        )