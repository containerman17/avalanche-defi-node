//! `snow/consensus/snowball/parameters.go`.

use std::fmt;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub k: usize,
    pub alpha_preference: usize,
    pub alpha_confidence: usize,
    pub beta: usize,
    pub concurrent_repolls: usize,
    pub optimal_processing: usize,
    pub max_outstanding_items: usize,
    pub max_item_processing_time: Duration,
}

/// `DefaultParameters`, parameters.go:39-48.
pub const DEFAULT_PARAMETERS: Parameters = Parameters {
    k: 20,
    alpha_preference: 15,
    alpha_confidence: 15,
    beta: 20,
    concurrent_repolls: 4,
    optimal_processing: 10,
    max_outstanding_items: 256,
    max_item_processing_time: Duration::from_secs(30),
};

impl Default for Parameters {
    fn default() -> Self {
        DEFAULT_PARAMETERS
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametersInvalid(pub String);

impl fmt::Display for ParametersInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parameters invalid: {}", self.0)
    }
}

impl std::error::Error for ParametersInvalid {}

impl Parameters {
    /// `Parameters.Verify`, parameters.go:96-121, same checks in the same order.
    /// Fields are unsigned here, so the Go `<= 0` checks become `== 0`.
    pub fn verify(&self) -> Result<(), ParametersInvalid> {
        let p = self;
        let e = |s: String| Err(ParametersInvalid(s));
        if p.alpha_preference <= p.k / 2 {
            return e(format!("k = {}, alphaPreference = {}: fails the condition that: k/2 < alphaPreference", p.k, p.alpha_preference));
        }
        if p.alpha_confidence < p.alpha_preference {
            return e(format!("alphaPreference = {}, alphaConfidence = {}: fails the condition that: alphaPreference <= alphaConfidence", p.alpha_preference, p.alpha_confidence));
        }
        if p.k < p.alpha_confidence {
            return e(format!("k = {}, alphaConfidence = {}: fails the condition that: alphaConfidence <= k", p.k, p.alpha_confidence));
        }
        if p.alpha_confidence == 3 && p.alpha_preference == 28 {
            // Unreachable after the check above; kept because Go has it.
            return e("alphaConfidence = 3, alphaPreference = 28".into());
        }
        if p.concurrent_repolls == 0 {
            return e(format!("concurrentRepolls = {}: fails the condition that: 0 < concurrentRepolls", p.concurrent_repolls));
        }
        if p.concurrent_repolls > p.beta {
            return e(format!("concurrentRepolls = {}, beta = {}: fails the condition that: concurrentRepolls <= beta", p.concurrent_repolls, p.beta));
        }
        if p.optimal_processing == 0 {
            return e("optimalProcessing = 0: fails the condition that: 0 < optimalProcessing".into());
        }
        if p.max_outstanding_items == 0 {
            return e("maxOutstandingItems = 0: fails the condition that: 0 < maxOutstandingItems".into());
        }
        if p.max_item_processing_time.is_zero() {
            return e("maxItemProcessingTime = 0: fails the condition that: 0 < maxItemProcessingTime".into());
        }
        Ok(())
    }

    /// `MinPercentConnectedHealthy`, parameters.go:123-129.
    pub fn min_percent_connected_healthy(&self) -> f64 {
        const BUFFER: f64 = 0.2;
        let ratio = self.alpha_confidence as f64 / self.k as f64;
        ratio * (1.0 - BUFFER) + BUFFER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ported from snow/consensus/snowball/parameters_test.go TestParametersVerify.
    #[test]
    fn test_parameters_verify() {
        let base = DEFAULT_PARAMETERS;
        let cases: Vec<(&str, Parameters, bool)> = vec![
            ("valid", base, true),
            ("invalid K", Parameters { k: 0, alpha_preference: 1, alpha_confidence: 1, ..base }, false),
            ("invalid AlphaPreference 1", Parameters { k: 2, alpha_preference: 1, alpha_confidence: 1, ..base }, false),
            ("invalid AlphaPreference 0", Parameters { k: 1, alpha_preference: 0, alpha_confidence: 0, ..base }, false),
            ("invalid AlphaConfidence", Parameters { k: 3, alpha_preference: 3, alpha_confidence: 2, ..base }, false),
            ("invalid beta", Parameters { k: 1, alpha_preference: 1, alpha_confidence: 1, beta: 0, concurrent_repolls: 1, ..base }, false),
            ("first half fun", Parameters { k: 30, alpha_preference: 28, alpha_confidence: 30, beta: 2, concurrent_repolls: 1, ..base }, true),
            ("second half fun", Parameters { k: 2, alpha_preference: 2, alpha_confidence: 3, beta: 2, concurrent_repolls: 1, ..base }, false),
            ("fun invalid", Parameters { k: 30, alpha_preference: 28, alpha_confidence: 3, beta: 2, concurrent_repolls: 1, ..base }, false),
            ("too few ConcurrentRepolls", Parameters { k: 1, alpha_preference: 1, alpha_confidence: 1, beta: 1, concurrent_repolls: 0, ..base }, false),
            ("too many ConcurrentRepolls", Parameters { k: 1, alpha_preference: 1, alpha_confidence: 1, beta: 1, concurrent_repolls: 2, ..base }, false),
            ("invalid OptimalProcessing", Parameters { k: 1, alpha_preference: 1, alpha_confidence: 1, beta: 1, concurrent_repolls: 1, optimal_processing: 0, ..base }, false),
            ("invalid MaxOutstandingItems", Parameters { k: 1, alpha_preference: 1, alpha_confidence: 1, beta: 1, concurrent_repolls: 1, max_outstanding_items: 0, ..base }, false),
            ("invalid MaxItemProcessingTime", Parameters { k: 1, alpha_preference: 1, alpha_confidence: 1, beta: 1, concurrent_repolls: 1, max_item_processing_time: Duration::ZERO, ..base }, false),
        ];
        for (name, p, ok) in cases {
            assert_eq!(p.verify().is_ok(), ok, "{name}");
        }
    }

    #[test]
    fn test_min_percent_connected() {
        assert!((DEFAULT_PARAMETERS.min_percent_connected_healthy() - 0.8).abs() < 1e-12);
    }
}
