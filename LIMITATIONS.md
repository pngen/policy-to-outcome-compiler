# Policy-to-Outcome Compiler (POC) v1.0.0 - Limitations

## Subject Extraction
**Current Implementation**: Heuristic-based noun detection
- Uses simple word length filtering and keyword exclusion
- May fail on complex or ambiguous clauses
- Does not perform grammatical parsing or semantic analysis
- Example: "Cost of database queries" may extract "database" instead of "queries"

## Clause Parsing
**Current Implementation**: Period-delimited sentence boundaries
- Assumes policy uses periods to separate clauses
- Cannot handle abbreviations like "e.g.", "i.e." correctly
- May incorrectly split on mid-sentence periods
- Does not support alternative clause delimiters

## Action Verb Detection
**Current Implementation**: Keyword matching approach
- Uses a fixed list of action verbs (must, shall, require, log, audit, record)
- May produce false positives with words that contain these keywords
- Does not validate grammatical context or usage
- Example: "system must" is valid but "system must be secure" may be misinterpreted

## Authority Requirements
**Current Implementation**: Explicit principal enforcement
- All authority clauses must explicitly name SYSTEM, USER, or SERVICE
- No implicit authority inference allowed
- Principal names are matched using word boundaries to prevent false positives
- Example: "All actions must be logged by SYSTEMATIC" would not match "SYSTEM"

## Cost Constraint Validation
**Current Implementation**: Explicit unit requirement
- Cost clauses must include explicit measurement units (USD, EUR, tokens, etc.)
- Currency symbols ($, €, £, ¥) are rejected as units to prevent ambiguity
- No automatic currency conversion or inference
- No ceiling or quota validation beyond presence of unit
- Example: "Cost cannot exceed $1000" fails because no explicit unit like "USD"

## Future Improvements (Planned)
- Enhanced subject extraction using NLP libraries
- More sophisticated clause boundary detection
- Grammatical context analysis for action verbs
- Optional configuration for relaxed validation modes
- Support for alternative clause delimiters