#!/usr/bin/env python3
"""Threat scoring: STRIDE categories, likelihood x impact (1-5 each,
score 1-25), optional DREAD (five factors 1-10, averaged), residual
risk after mitigations, and a 5x5 heatmap.

Bands: 1-4 low · 5-9 medium · 10-16 high · 17-25 critical.
DREAD bands (average): <4 low · 4-<6 medium · 6-<8 high · >=8 critical.
A prioritisation aid for your own threat model, not a certification.
"""
STRIDE = ("spoofing", "tampering", "repudiation", "information_disclosure",
          "denial_of_service", "elevation_of_privilege")
STRIDE_LABELS = {
    "spoofing": "Spoofing (pretending to be someone else)",
    "tampering": "Tampering (changing data)",
    "repudiation": "Repudiation (denying an action)",
    "information_disclosure": "Information disclosure (leaking data)",
    "denial_of_service": "Denial of service (making it unavailable)",
    "elevation_of_privilege": "Elevation of privilege (gaining rights)",
}
LEVELS = ("low", "medium", "high", "critical")
DREAD_FIELDS = ("dread_damage", "dread_repro", "dread_exploit",
                "dread_users", "dread_discover")


def _validate(value, label, lo, hi):
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a whole number from {lo} to {hi}")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a whole number from {lo} to {hi}") from None
    if isinstance(value, float) and value != number:
        raise ValueError(f"{label} must be a whole number from {lo} to {hi}")
    if (not isinstance(value, (int, float))
            and str(value).strip() != str(number)):
        raise ValueError(f"{label} must be a whole number from {lo} to {hi}")
    if not lo <= number <= hi:
        raise ValueError(f"{label} must be between {lo} and {hi}")
    return number


def validate_scale(value, label="value"):
    """Int 1-5 or ValueError (bools/floats/junk rejected)."""
    return _validate(value, label, 1, 5)


def validate_dread(value, label="dread"):
    """Int 1-10 or ValueError."""
    return _validate(value, label, 1, 10)


def validate_stride(value):
    v = str(value or "").strip().lower().replace(" ", "_").replace("-", "_")
    aliases = {"info_disclosure": "information_disclosure",
               "dos": "denial_of_service", "eop": "elevation_of_privilege"}
    v = aliases.get(v, v)
    if v not in STRIDE:
        raise ValueError(f"stride must be one of: {', '.join(STRIDE)}")
    return v


def threat_score(likelihood, impact):
    return validate_scale(likelihood, "likelihood") * validate_scale(impact, "impact")


def risk_level(score):
    if isinstance(score, bool) or int(score) != score:
        raise ValueError("score must be a whole number from 1 to 25")
    score = int(score)
    if not 1 <= score <= 25:
        raise ValueError("score must be between 1 and 25")
    if score >= 17:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def level_for(likelihood, impact):
    return risk_level(threat_score(likelihood, impact))


def dread_score(threat):
    """Average of the five DREAD factors, or None if any is missing."""
    values = []
    for field in DREAD_FIELDS:
        v = threat[field] if not isinstance(threat, dict) else threat.get(field)
        if v is None:
            return None
        values.append(validate_dread(v, field))
    return round(sum(values) / len(values), 2)


def dread_level(score):
    if score is None:
        return None
    if not 1 <= float(score) <= 10:
        raise ValueError("DREAD score must be between 1 and 10")
    if score >= 8:
        return "critical"
    if score >= 6:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def annotate(threat):
    """Inherent/residual scores+levels, reduction %, DREAD score+level."""
    inherent = threat_score(threat["likelihood"], threat["impact"])
    residual = threat_score(threat["residual_likelihood"], threat["residual_impact"])
    dread = dread_score(threat)
    return {
        "inherent_score": inherent, "inherent_level": risk_level(inherent),
        "residual_score": residual, "residual_level": risk_level(residual),
        "reduction_pct": round(100 * (inherent - residual) / inherent) if inherent else 0,
        "dread_score": dread, "dread_level": dread_level(dread),
    }


def stride_coverage(threats):
    """{stride: count} for all six categories (zeros included)."""
    counts = {s: 0 for s in STRIDE}
    for t in threats:
        counts[t["stride"]] = counts.get(t["stride"], 0) + 1
    return counts


def uncovered_stride(threats):
    """STRIDE categories with no threat yet — a modelling gap hint."""
    return [s for s, n in stride_coverage(threats).items() if n == 0]


def heatmap_counts(threats, residual=False):
    counts = {(l, i): 0 for l in range(1, 6) for i in range(1, 6)}
    for t in threats:
        key = ((int(t["residual_likelihood"]), int(t["residual_impact"]))
               if residual else (int(t["likelihood"]), int(t["impact"])))
        counts[key] = counts.get(key, 0) + 1
    return counts


def heatmap_matrix(threats, residual=False):
    """Rows likelihood 5 (top) down to 1, cells impact 1..5."""
    counts = heatmap_counts(threats, residual=residual)
    rows = []
    for likelihood in range(5, 0, -1):
        cells = [{"impact": i, "count": counts[(likelihood, i)],
                  "score": likelihood * i, "level": risk_level(likelihood * i)}
                 for i in range(1, 6)]
        rows.append({"likelihood": likelihood, "cells": cells})
    return rows
