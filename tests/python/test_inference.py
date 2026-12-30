from ai_engine.inference import CLASS_NAMES, FEATURE_COUNT, InferenceEngine, demo_probabilities


def test_feature_contract_and_benign_prediction():
    engine = InferenceEngine(model_dir="saved_models_does_not_exist")
    result = engine.predict([0.0] * FEATURE_COUNT)
    assert result["attack_type"] == "Benign"
    assert result["is_attack"] is False
    assert set(result["probabilities"]) == set(CLASS_NAMES)
    assert abs(sum(result["probabilities"].values()) - 1.0) < 0.0001


def test_syn_flood_pattern_is_classified():
    features = [0.0] * FEATURE_COUNT
    features[1] = 200.0
    features[30] = 200.0
    features[33] = 1.0
    probabilities = demo_probabilities(features)
    assert CLASS_NAMES[probabilities.index(max(probabilities))] == "DoS"


def test_zero_return_ratio_can_indicate_exfiltration():
    features = [0.0] * FEATURE_COUNT
    features[3] = 20_000_000.0
    features[37] = 0.0
    probabilities = demo_probabilities(features)
    assert CLASS_NAMES[probabilities.index(max(probabilities))] == "WebAttack"


def test_invalid_feature_count_is_rejected():
    engine = InferenceEngine(model_dir="saved_models_does_not_exist")
    try:
        engine.predict([1.0, 2.0])
    except ValueError as error:
        assert "Expected 54 features" in str(error)
    else:
        raise AssertionError("Expected ValueError")
