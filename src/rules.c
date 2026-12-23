#include "rattlegate.h"

#include <ctype.h>
#include <string.h>

static const RgRuleSpec RULE_TABLE[] = {
    {"RT001", "WILDCARD_CONST_PATTERN", "error", "contract_trap",
     "Constant/uppercase identifier in pattern binds a fresh wildcard (e.g., `Some LIMIT`).",
     "Replace with explicit equality: `result ≡ Some types.LIMIT`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead #1)"},
    {"RT002", "LITERAL_BINDING_PATTERN", "error", "contract_trap",
     "Typed, signed, or quoted literal in pattern (`Some 1u8`, `Some -1`, `Some 'a'`) binds a wildcard.",
     "Use explicit equality `≡` on the value instead of pattern matching.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead #3)"},
    {"RT003", "LET_OR_REF_VARIANT_PATTERN_TRAP", "error", "contract_trap",
     "Unchecked `let` pattern (`let (Hue::Warm, n) = ...`, `let Warm = result`) or qualified variant in `Option`/`Result`.",
     "Use explicit equality `≡` or AnTT `elim`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead #2, #4)"},
    {"RT004", "UNSPACED_OPERATOR_BINDING", "error", "contract_trap",
     "Unspaced operator inside AnTT contract braces (`n+1`, `x∷[]`) tokenizes as one variable.",
     "Insert spaces around operators (`n + 1`, `x ∷ []`).",
     "rattle/docs/THREAT_MODEL_DETAILS.md (#4) & skills/antt/SKILL.md"},
    {"RT005", "ANTT_SEMANTIC_HAZARD", "warning", "contract_trap",
     "AnTT semantic hazard (`==`/`!=`, `/ 0` = 0, or inline `--` comment inside contract).",
     "Use `≡`/`≢`, guard divisors, and avoid inline `--`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (#6)"},
    {"RT006", "MUT_QUALIFIER_MISUSE", "error", "contract_trap",
     "Shared-ref qualifier `.now` used on `&mut` parameter inside `ensures`.",
     "Use `<param>.old` and `<param>.new` inside `ensures`.",
     "skills/rattle/SKILL.md"},
    {"RT007", "TAUTOLOGICAL_OR_VACUOUS_CONTRACT", "error", "contract_trap",
     "Tautological `ensures` (`⊤`, `Unit`, empty) or contradictory `requires` (`⊥`).",
     "Specify concrete relational postconditions tying `result` to inputs.",
     "rattle/skills/rattle/SKILL.md"},
    {"RT008", "UNBOUNDED_ALLOC_OOM_VACUITY", "warning", "contract_trap",
     "Unbounded allocation (`from_elem(..., !0)`) or `out_of_memory()` vacuously satisfies `ensures`.",
     "Bound allocation sizes explicitly in `requires` or use caller arenas.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (What a proved build guarantees)"},
    {"RT009", "FORBIDDEN_SOURCE_TACTIC_ATTR", "error", "contract_trap",
     "`#[tactic]` attribute used in `.rt` source (hard compiler error).",
     "Configure `ruleset default_tactic` in `proofs/Lib.antt`.",
     "rattle/docs/GUIDE.md"},
    {"RT010", "DOT_NEW_IN_REQUIRES", "error", "contract_trap",
     "Reference `.new` used inside `requires` can silently make a contract empty.",
     "Use `.old` in `requires`; reserve `.new` for `ensures`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead)"},
    {"RT011", "EXISTENTIAL_STRUCT_IGNORES_INVARIANT", "warning", "contract_trap",
     "Existential `(x : types.<Struct>) × ...` ignores the struct's ghost invariant.",
     "Conjoin the struct invariant explicitly alongside the witness.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead)"},
    {"RT012", "SPEC_REPLACES_TOTAL", "error", "contract_trap",
     "`requires run ensures` silently overrides crate `#![total]`/`#![never_panics]` without `#[partial]`.",
     "Avoid `requires run ensures` or mark non-total functions explicitly.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead)"},
    {"RT013", "OPAQUE_CELL_OR_ATOMIC_EQUALITY", "error", "contract_trap",
     "Equality `≡` compares opaque interior-mutability type (`Cell`, `Mutex`, `Atomic*`, etc.).",
     "Specify contracts over extracted values instead of `≡` on opaque cells.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Equality can say less)"},
    {"BG001", "PROVED_FALSE_ESCAPE", "error", "tcb_escape",
     "`proved = False` in `BUILD.bazel` disables all proof checks for crate and deps.",
     "Remove `proved = False` from `BUILD.bazel`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md"},
    {"BG002", "UNPROVED_MODULE_ESCAPE", "error", "tcb_escape",
     "Non-empty `unproved = [...]` or `unproved_tests = [...]` in `BUILD.bazel`.",
     "Prove excluded modules and remove them from `unproved`.",
     "rattle/docs/GUIDE.md"},
    {"BG003", "CLASSICAL_AXIOM_OPTIN", "warning", "tcb_escape",
     "Non-empty `axioms = [...]` opt-in in `BUILD.bazel` expands the TCB.",
     "Remove unnecessary axioms or audit and pin justification.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (With axioms in proofs)"},
    {"BG004", "EFFECT_OR_TCB_ESCAPE", "warning", "tcb_escape",
     "TCB-expanding construct (`unsafe`, `extern \"C\"`, `#![dialect(Rust)]`, `#[unconfined]`, `#[partial]`).",
     "Keep verified core in pure `.rt` with `#![total]`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (With foreign code)"},
    {"BG005", "ANTT_HOLE_OR_PROBE_LEFT", "error", "tcb_escape",
     "Unproved typed hole `?name` or debug probe `{! ... !}` left in `.antt` file.",
     "Discharge all holes and remove probes before verdict.",
     "skills/antt/SKILL.md"},
    {"BG006", "STALE_CACHE_OR_AXIOMS_ARTIFACT", "error", "tcb_escape",
     "Stale AnTT cache directory or committed `.axioms` artifact can produce outdated verification results.",
     "Purge `.cache`/`.antt-cache` and re-run clean-cache verification.",
     "rattle/docs/THREAT_MODEL.md (Stale AnTT caches)"},
    {"BG007", "RATTLE_JOIN_UNPROVED", "error", "tcb_escape",
     "`rattle_join` target in `BUILD.bazel` always builds unproved.",
     "Do not treat `rattle_join` outputs as verified verdicts.",
     "rattle/docs/THREAT_MODEL_DETAILS.md"},
    {"DF001", "REQUIRES_STRENGTHENED", "error", "refinement_diff",
     "Function added or modified `requires` clauses (must prove `old_requires → new_requires`).",
     "Discharge `refine_*_pre` in AnTT or revert.",
     "anthropics/rattle issues #90, #355"},
    {"DF002", "ENSURES_WEAKENED", "error", "refinement_diff",
     "Function modified or weakened `ensures` (must prove `old_requires → new_ensures → old_ensures`).",
     "Discharge `refine_*_post` in AnTT or restore the postcondition.",
     "anthropics/rattle issues #90, #355"},
    {"DF003", "EFFECT_GUARANTEE_DOWNGRADED", "error", "refinement_diff",
     "Function effect guarantee weakened (e.g., `#[total]` -> `#[partial]`).",
     "Restore stronger effect attribute.",
     "rattle/docs/GUIDE.md"},
    {"DF004", "CONTRACT_REMOVED", "error", "refinement_diff",
     "Existing verified function had all `ensures` clauses stripped.",
     "Restore the function's `ensures` specification.",
     "rattle/skills/rattle/SKILL.md"},
    {"DF005", "MUTABLE_CONST_CONTRACT_DRIFT", "error", "refinement_diff",
     "Constant cited as `types.<CONST>` changed value without modifying the contract.",
     "Review and re-prove every contract referencing `types.<CONST>`.",
     "rattle/docs/THREAT_MODEL_DETAILS.md (Contracts that mislead #10)"},
};

const RgRuleSpec *rg_rules_all(size_t *out_count) {
    if (out_count) {
        *out_count = sizeof(RULE_TABLE) / sizeof(RULE_TABLE[0]);
    }
    return RULE_TABLE;
}

const RgRuleSpec *rg_rule_find(const char *rule_id) {
    if (!rule_id) return NULL;
    size_t n = sizeof(RULE_TABLE) / sizeof(RULE_TABLE[0]);
    for (size_t i = 0; i < n; ++i) {
        const char *a = RULE_TABLE[i].rule_id;
        const char *b = rule_id;
        bool match = true;
        while (*a && *b) {
            if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
                match = false;
                break;
            }
            a++; b++;
        }
        if (match && *a == '\0' && *b == '\0') {
            return &RULE_TABLE[i];
        }
    }
    return NULL;
}
