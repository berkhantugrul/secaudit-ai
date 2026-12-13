package secaudit.policy

import rego.v1

# SecAudit-AI Deterministic Security Policy (OPA Rego v1)
# Standards: OWASP LLM09 (Hallucinated Packages / Unsafe Output) & EU AI Act Article 14 (Human Oversight)

deny_reasons contains msg if {
    input.ast_validation.ast_valid == false
    msg := sprintf("DENY: Synthesized patch failed Python AST syntax validation (%v).", [input.ast_validation.syntax_error])
}

deny_reasons contains msg if {
    count(input.ast_validation.flagged_imports) > 0
    msg := sprintf("DENY: Disallowed or hallucinated package import detected (OWASP LLM09): %v.", [input.ast_validation.flagged_imports])
}

deny_reasons contains msg if {
    count(input.ast_validation.dangerous_calls) > 0
    msg := sprintf("DENY: Unsafe sink remains in patched code: %v.", [input.ast_validation.dangerous_calls])
}

review_reasons contains msg if {
    some v in input.vulnerabilities
    v.severity == "CRITICAL"
    msg := sprintf("REVIEW: CRITICAL severity vulnerability (%s - %s) requires human approval (EU AI Act Art. 14).", [v.cwe_id, v.title])
}

review_reasons contains msg if {
    some v in input.vulnerabilities
    v.severity == "HIGH"
    msg := sprintf("REVIEW: HIGH severity vulnerability (%s - %s) requires human approval (EU AI Act Art. 14).", [v.cwe_id, v.title])
}

action := "DENY" if {
    count(deny_reasons) > 0
} else := "REQUIRE_HUMAN_REVIEW" if {
    count(review_reasons) > 0
} else := "ALLOW"

requires_human_signoff := true if {
    action != "ALLOW"
} else := false

reasons := sort(deny_reasons) if {
    action == "DENY"
} else := sort(review_reasons) if {
    action == "REQUIRE_HUMAN_REVIEW"
} else := ["ALLOW: Patch passed AST syntax, allowlist import, dangerous-call, and severity policy gates."]

decision := {
    "action": action,
    "requires_human_signoff": requires_human_signoff,
    "reasons": reasons,
}
