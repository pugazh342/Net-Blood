"""Deterministic rule and composite-severity decisions for flow records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RuleMatch:
    name: str
    attack_type: str
    severity: str
    score: float
    description: str


def _value(features: list[float], index: int, default: float = 0.0) -> float:
    return features[index] if 0 <= index < len(features) else default


def evaluate_rules(features: list[float]) -> RuleMatch | None:
    """Return the highest-scoring matching rule, if any.

    Thresholds mirror ``crates/alert_engine/src/rules.rs``. The feature vector
    is validated by the inference/API layer before this function is called.
    """

    packets = _value(features, 1) + _value(features, 2)
    forward_bytes = _value(features, 3)
    bytes_per_second = _value(features, 13)
    packets_per_second = _value(features, 14)
    average_packet_size = _value(features, 38)
    down_up_ratio = _value(features, 37)
    syn = _value(features, 30)
    rst = _value(features, 31)
    ack = _value(features, 33)
    matches: list[RuleMatch] = []

    if syn > 50 and ack < 5 and packets > 100:
        matches.append(RuleMatch("SYN_FLOOD", "DoS", "CRITICAL", 1.0, "SYN flood pattern: high SYN count with few ACK flags"))
    if 0 < average_packet_size < 60 and rst > 5 and packets_per_second > 100:
        matches.append(RuleMatch("PORT_SCAN", "PortScan", "HIGH", 0.8, "Small-packet, reset-heavy scan pattern detected"))
    if down_up_ratio < 0.1 and forward_bytes > 10_000_000:
        matches.append(RuleMatch("DATA_EXFILTRATION", "WebAttack", "CRITICAL", 1.0, "Unusually large outbound flow with minimal return traffic"))
    if rst > 5 and packets_per_second > 100:
        matches.append(RuleMatch("BRUTE_FORCE", "BruteForce", "HIGH", 0.8, "Repeated connection attempts and reset responses detected"))
    if bytes_per_second > 100_000_000:
        matches.append(RuleMatch("DDoS_VOLUME", "DDoS", "CRITICAL", 1.0, "Sustained high-volume traffic threshold exceeded"))
    if 0 < packets_per_second < 2 and _value(features, 0) > 30_000_000:
        matches.append(RuleMatch("SLOW_DOS", "DoS", "MEDIUM", 0.6, "Low-rate, long-duration connection pattern detected"))
    if _value(features, 1) > 0 and _value(features, 2) > _value(features, 1) * 4 and packets_per_second > 20:
        matches.append(RuleMatch("BOTNET_BEACON", "Botnet", "HIGH", 0.8, "Asymmetric beacon-like traffic pattern detected"))

    if not matches:
        return None
    return max(matches, key=lambda match: match.score)


def severity_for_score(score: float) -> str:
    if score >= 0.90:
        return "CRITICAL"
    if score >= 0.75:
        return "HIGH"
    if score >= 0.55:
        return "MEDIUM"
    return "LOW"


SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def max_severity(left: str, right: str) -> str:
    """Return the more severe of two severity labels."""

    return left if SEVERITY_RANK.get(left, 0) >= SEVERITY_RANK.get(right, 0) else right


def decide(features: list[float], prediction: dict[str, Any]) -> dict[str, Any]:
    """Combine ML confidence and rule evidence using the 70/30 contract.

    The numeric composite keeps the documented 70/30 weighting, but a matched
    deterministic rule also acts as a severity floor so that a high-severity rule
    is not downgraded to LOW merely because the ML model is benign/uncertain.
    """

    rule = evaluate_rules(features)
    ml_score = float(prediction["confidence"]) if prediction["is_attack"] else 0.0
    rule_score = rule.score if rule else 0.0
    composite = ml_score * 0.7 + rule_score * 0.3
    severity = severity_for_score(composite)
    if rule is not None:
        severity = max_severity(severity, rule.severity)
    return {
        "rule": rule,
        "composite_score": composite,
        "severity": severity,
    }


def alert_for_prediction(features: list[float], prediction: dict[str, Any]) -> dict[str, Any] | None:
    """Build an alert payload, or return None for a benign flow with no rule."""

    decision = decide(features, prediction)
    deterministic_rule = decision["rule"]
    rule = deterministic_rule
    if not prediction["is_attack"] and rule is None:
        return None
    if rule is None:
        rule = RuleMatch(
            "ML_CLASSIFICATION",
            prediction["attack_type"],
            decision["severity"],
            float(prediction["confidence"]),
            f'ML classified flow as {prediction["attack_type"]}',
        )

    ml_confidence = float(prediction["confidence"])
    if deterministic_rule is not None:
        # A real rule fired. When the ML model agrees, corroborate its confidence
        # with the rule strength; when the model says benign, the rule's own score
        # is the meaningful detection confidence (not the benign-class probability).
        if prediction["is_attack"]:
            confidence = max(ml_confidence, deterministic_rule.score)
        else:
            confidence = deterministic_rule.score
    else:
        confidence = ml_confidence

    return {
        "rule_name": rule.name,
        "severity": decision["severity"],
        "attack_type": prediction["attack_type"] if prediction["is_attack"] else rule.attack_type,
        "confidence": confidence,
        "description": rule.description,
        "composite_score": decision["composite_score"],
    }
