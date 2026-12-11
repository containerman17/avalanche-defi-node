//! Unary and binary snowflake, `snow/consensus/snowball/{unary,binary}_snowflake.go`
//! and `binary_slush.go`. The chain manager builds Topological with
//! `snowball.SnowflakeFactory` (chains/manager.go:933 and :1358 in v1.15.3),
//! so the snowball variants (preference strength) are not used on the
//! network and are not ported.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminationCondition {
    pub alpha_confidence: usize,
    pub beta: usize,
}

/// `newSingleTerminationCondition`.
pub fn single_termination_condition(alpha_confidence: usize, beta: usize) -> Vec<TerminationCondition> {
    vec![TerminationCondition { alpha_confidence, beta }]
}

#[derive(Clone, Debug)]
pub struct UnarySnowflake {
    alpha_preference: usize,
    termination_conditions: Vec<TerminationCondition>,
    confidence: Vec<usize>,
    finalized: bool,
}

impl UnarySnowflake {
    pub fn new(alpha_preference: usize, termination_conditions: Vec<TerminationCondition>) -> Self {
        let n = termination_conditions.len();
        UnarySnowflake { alpha_preference, termination_conditions, confidence: vec![0; n], finalized: false }
    }

    /// unary_snowflake.go RecordPoll. Note: Go does not check `finalized` or
    /// `alphaPreference` here; the callers do the alpha check.
    pub fn record_poll(&mut self, count: usize) {
        for i in 0..self.termination_conditions.len() {
            let tc = self.termination_conditions[i];
            if count < tc.alpha_confidence {
                self.confidence[i..].iter_mut().for_each(|c| *c = 0);
                return;
            }
            self.confidence[i] += 1;
            if self.confidence[i] >= tc.beta {
                self.finalized = true;
                return;
            }
        }
    }

    pub fn record_unsuccessful_poll(&mut self) {
        self.confidence.iter_mut().for_each(|c| *c = 0);
    }

    pub fn finalized(&self) -> bool {
        self.finalized
    }

    pub fn extend(&self, choice: usize) -> BinarySnowflake {
        BinarySnowflake {
            preference: choice,
            confidence: self.confidence.clone(),
            alpha_preference: self.alpha_preference,
            termination_conditions: self.termination_conditions.clone(),
            finalized: self.finalized,
        }
    }

    pub fn clone_unary(&self) -> UnarySnowflake {
        self.clone()
    }
}

#[derive(Clone, Debug)]
pub struct BinarySnowflake {
    /// binarySlush.preference
    preference: usize,
    alpha_preference: usize,
    termination_conditions: Vec<TerminationCondition>,
    confidence: Vec<usize>,
    finalized: bool,
}

impl BinarySnowflake {
    pub fn new(alpha_preference: usize, termination_conditions: Vec<TerminationCondition>, choice: usize) -> Self {
        let n = termination_conditions.len();
        BinarySnowflake { preference: choice, alpha_preference, termination_conditions, confidence: vec![0; n], finalized: false }
    }

    pub fn preference(&self) -> usize {
        self.preference
    }

    /// binary_snowflake.go RecordPoll.
    pub fn record_poll(&mut self, count: usize, choice: usize) {
        if self.finalized {
            return;
        }
        if count < self.alpha_preference {
            self.record_unsuccessful_poll();
            return;
        }
        if choice != self.preference {
            self.confidence.iter_mut().for_each(|c| *c = 0);
        }
        self.preference = choice;
        for i in 0..self.termination_conditions.len() {
            let tc = self.termination_conditions[i];
            if count < tc.alpha_confidence {
                self.confidence[i..].iter_mut().for_each(|c| *c = 0);
                return;
            }
            self.confidence[i] += 1;
            if self.confidence[i] >= tc.beta {
                self.finalized = true;
                return;
            }
        }
    }

    pub fn record_unsuccessful_poll(&mut self) {
        self.confidence.iter_mut().for_each(|c| *c = 0);
    }

    pub fn finalized(&self) -> bool {
        self.finalized
    }
}

fn go_ints(v: &[usize]) -> String {
    let parts: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", parts.join(" "))
}

impl std::fmt::Display for UnarySnowflake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SF(Confidence = {}, Finalized = {})", go_ints(&self.confidence), self.finalized)
    }
}

impl std::fmt::Display for BinarySnowflake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SF(Confidence = {}, Finalized = {}, SL(Preference = {}))", go_ints(&self.confidence), self.finalized, self.preference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ported from unary_snowflake_test.go TestUnarySnowflake.
    #[test]
    fn test_unary_snowflake() {
        let (ap, ac, beta) = (1, 2, 2);
        let mut sf = UnarySnowflake::new(ap, single_termination_condition(ac, beta));
        let st = |sf: &UnarySnowflake, c: usize, f: bool| {
            assert_eq!(sf.confidence, vec![c]);
            assert_eq!(sf.finalized(), f);
        };
        sf.record_poll(ac);
        st(&sf, 1, false);
        sf.record_unsuccessful_poll();
        st(&sf, 0, false);
        sf.record_poll(ac);
        st(&sf, 1, false);
        let clone = sf.clone_unary();
        st(&clone, 1, false);
        let mut bin = clone.extend(0);
        bin.record_unsuccessful_poll();
        bin.record_poll(ac, 1);
        assert!(!bin.finalized());
        bin.record_poll(ac, 1);
        assert_eq!(bin.preference(), 1);
        assert!(bin.finalized());
        sf.record_poll(ac);
        st(&sf, 2, true);
        sf.record_unsuccessful_poll();
        st(&sf, 0, true);
        sf.record_poll(ac);
        st(&sf, 1, true);
    }

    // Ported from binary_snowflake_test.go TestBinarySnowflake.
    #[test]
    fn test_binary_snowflake() {
        let (blue, red) = (0, 1);
        let (ap, ac, beta) = (1, 2, 2);
        let mut sf = BinarySnowflake::new(ap, single_termination_condition(ac, beta), red);
        assert_eq!(sf.preference(), red);
        sf.record_poll(ac, blue);
        assert_eq!(sf.preference(), blue);
        assert!(!sf.finalized());
        sf.record_poll(ac, red);
        assert_eq!(sf.preference(), red);
        sf.record_poll(ac, blue);
        assert_eq!(sf.preference(), blue);
        sf.record_poll(ap, red);
        assert_eq!(sf.preference(), red);
        assert!(!sf.finalized());
        sf.record_poll(ac, blue);
        assert_eq!(sf.preference(), blue);
        assert!(!sf.finalized());
        sf.record_poll(ac, blue);
        assert_eq!(sf.preference(), blue);
        assert!(sf.finalized());
    }
}
