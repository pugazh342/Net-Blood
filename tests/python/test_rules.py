from ai_engine.rules import decide, evaluate_rules, max_severity, alert_for_prediction


BENIGN = {"confidence": 0.97, "is_attack": False, "attack_type": "Benign"}
ATTACK = {"confidence": 0.96, "is_attack": True, "attack_type": "DoS"}


def vector(overrides=None):
    features = [0.0] * 54
    for index, value in (overrides or {}).items():
        features[index] = value
    return features


SYN = vector({1: 200.0, 30: 200.0, 33: 1.0})
BRUTE = vector({14: 200.0, 31: 10.0, 38: 500.0})
SLOW = vector({0: 40_000_000.0, 14: 1.0})
PORT_SCAN = vector({14: 200.0, 31: 10.0, 38: 42.0})


def test_rules_still_match():
    assert evaluate_rules(SYN).name == "SYN_FLOOD"
    assert evaluate_rules(BRUTE).name == "BRUTE_FORCE"
    assert evaluate_rules(SLOW).name == "SLOW_DOS"
    assert evaluate_rules(PORT_SCAN).name in {"PORT_SCAN", "BRUTE_FORCE"}


def test_max_severity_ordering():
    assert max_severity("LOW", "CRITICAL") == "CRITICAL"
    assert max_severity("HIGH", "MEDIUM") == "HIGH"
    assert max_severity("HIGH", "HIGH") == "HIGH"


def test_critical_rule_is_not_downgraded_by_benign_ml():
    decision = decide(SYN, BENIGN)
    # The numeric 70/30 composite is unchanged: 0*0.7 + 1.0*0.3 = 0.30 ...
    assert abs(decision["composite_score"] - 0.30) < 1e-12
    # ... but the rule's own CRITICAL severity is a floor for the alert.
    assert decision["severity"] == "CRITICAL"

    alert = alert_for_prediction(SYN, BENIGN)
    assert alert is not None
    assert alert["severity"] == "CRITICAL"
    assert alert["rule_name"] == "SYN_FLOOD"
    # Rule-only detection must report the rule strength, not the benign-class 0.97.
    assert alert["confidence"] == 1.0
    assert alert["attack_type"] == "DoS"


def test_high_rule_only_keeps_high_severity_and_confidence():
    alert = alert_for_prediction(BRUTE, BENIGN)
    assert alert is not None
    assert alert["severity"] == "HIGH"
    assert abs(alert["confidence"] - 0.8) < 1e-12


def test_medium_rule_only_keeps_medium_severity():
    alert = alert_for_prediction(SLOW, BENIGN)
    assert alert is not None
    assert alert["severity"] == "MEDIUM"
    assert abs(alert["confidence"] - 0.6) < 1e-12


def test_ml_and_rule_confidence_corroborate():
    alert = alert_for_prediction(SYN, ATTACK)
    assert alert is not None
    assert alert["severity"] == "CRITICAL"
    # max(ML 0.96, rule 1.0)
    assert alert["confidence"] == 1.0


def test_benign_flow_without_rule_has_no_alert():
    assert alert_for_prediction([0.0] * 54, BENIGN) is None
