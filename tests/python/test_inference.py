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


class IdentityScaler:
    def transform(self, values):
        return values


class FakeDNN:
    def predict(self, values, verbose=0):
        return [[0.01] * 7 + [0.93]]


class FakeAutoencoder:
    def predict(self, values, verbose=0):
        return [[0.0] * 54]


def test_dnn_probabilities_are_used_when_artifact_is_loaded():
    engine = InferenceEngine(model_dir="saved_models_does_not_exist")
    engine.model_type = "dnn"
    engine.scaler = IdentityScaler()
    engine.dnn_model = FakeDNN()
    result = engine.predict([0.0] * 54)
    assert result["model_source"] == "dnn-trained"
    assert result["attack_type"] == "ZeroDay"


def test_autoencoder_anomaly_can_boost_zero_day_in_ensemble():
    engine = InferenceEngine(model_dir="saved_models_does_not_exist")
    engine.model_type = "ensemble"
    engine.scaler = IdentityScaler()
    engine.autoencoder_model = FakeAutoencoder()
    engine.autoencoder_threshold = 0.01
    result = engine.predict([1.0] * 54)
    assert result["model_source"] == "ensemble-autoencoder"
    assert result["attack_type"] == "ZeroDay"
