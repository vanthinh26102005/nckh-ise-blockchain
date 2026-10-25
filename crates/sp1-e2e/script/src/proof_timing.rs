use std::time::Instant;

#[derive(Debug)]
pub struct ProofTiming {
    pub preparation_ms: f64,
    pub sdk_prove_ms: f64,
    pub verify_and_public_values_ms: f64,
}

/// Preparation includes host evaluation/encoding and, for epochs, child verification.
pub fn timed_proof<T>(
    preparation_started: Instant,
    prove: impl FnOnce() -> Result<T, String>,
    verify: impl FnOnce(&T) -> Result<(), String>,
) -> Result<(T, ProofTiming), String> {
    let preparation_ms = preparation_started.elapsed().as_secs_f64() * 1000.0;
    let started = Instant::now();
    let proof = prove()?;
    let sdk_prove_ms = started.elapsed().as_secs_f64() * 1000.0;
    let started = Instant::now();
    verify(&proof)?;
    let verify_and_public_values_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok((
        proof,
        ProofTiming {
            preparation_ms,
            sdk_prove_ms,
            verify_and_public_values_ms,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, time::Duration};

    #[test]
    fn separates_preparation_proving_and_checked_verification() {
        let started = Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        let verified = Cell::new(false);
        let (value, timing) = timed_proof(
            started,
            || {
                std::thread::sleep(Duration::from_millis(2));
                Ok(42)
            },
            |value| {
                assert_eq!(*value, 42);
                std::thread::sleep(Duration::from_millis(2));
                verified.set(true);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(value, 42);
        assert!(verified.get());
        assert!(timing.preparation_ms >= 2.0);
        assert!(timing.sdk_prove_ms >= 2.0);
        assert!(timing.verify_and_public_values_ms >= 2.0);
        assert!(
            timing.preparation_ms + timing.sdk_prove_ms + timing.verify_and_public_values_ms
                <= started.elapsed().as_secs_f64() * 1000.0
        );
    }

    #[test]
    fn failed_proving_or_verification_never_returns_a_success_measurement() {
        let result = timed_proof(
            Instant::now(),
            || Err::<(), _>("prove failed".into()),
            |_| panic!("verification must not run after failed proving"),
        );
        assert_eq!(result.unwrap_err(), "prove failed");
        let result = timed_proof(Instant::now(), || Ok(42), |_| Err("verify failed".into()));
        assert_eq!(result.unwrap_err(), "verify failed");
    }
}
