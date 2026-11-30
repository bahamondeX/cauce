//! Passive endpoint ejection with a single cancellation-safe recovery probe.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActiveSettings {
    #[serde(deserialize_with = "crate::config::milliseconds")]
    pub interval_ms: u64,
    #[serde(deserialize_with = "crate::config::milliseconds")]
    pub timeout_ms: u64,
    pub failures: u8,
    pub successes: u8,
}

impl ActiveSettings {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (100..=300_000).contains(&self.interval_ms)
                && (10..=self.interval_ms.min(30_000)).contains(&self.timeout_ms)
                && (1..=10).contains(&self.failures)
                && (1..=10).contains(&self.successes),
            "invalid active upstream health interval, timeout or threshold"
        );
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct ActiveHealth {
    unhealthy: AtomicBool,
    pub(crate) dns_cursor: AtomicUsize,
}

impl ActiveHealth {
    pub(crate) fn eligible(&self) -> bool {
        !self.unhealthy.load(Ordering::Relaxed)
    }
}

type Check = dyn Fn() -> Pin<Box<dyn Future<Output = Option<bool>> + Send>> + Send + Sync;

pub(crate) struct ActiveProbe {
    check: Box<Check>,
    health: Arc<ActiveHealth>,
    policy: ActiveSettings,
    seed: u64,
    runs: u64,
    streak: u8,
    next: tokio::time::Instant,
}

impl ActiveProbe {
    pub(crate) fn new<F, T>(
        policy: ActiveSettings,
        health: Arc<ActiveHealth>,
        seed: u64,
        check: F,
    ) -> Self
    where
        F: Fn() -> T + Send + Sync + 'static,
        T: Future<Output = Option<bool>> + Send + 'static,
    {
        let seed = seed ^ u64::from(std::process::id());
        let jitter = crate::balance::mix(seed) % (policy.interval_ms / 4);
        Self {
            check: Box::new(move || Box::pin(check())),
            health,
            policy,
            seed,
            runs: 0,
            streak: 0,
            next: tokio::time::Instant::now() + Duration::from_millis(jitter),
        }
    }

    async fn run(&mut self, limit: &tokio::sync::Semaphore) {
        let _permit = limit
            .acquire()
            .await
            .expect("active health limit is never closed");
        let result = tokio::time::timeout(
            Duration::from_millis(self.policy.timeout_ms),
            (self.check)(),
        )
        .await
        .unwrap_or(Some(false));
        if let Some(success) = result {
            if success == self.health.eligible() {
                self.streak = 0;
            } else {
                self.streak += 1;
                let threshold = if success {
                    self.policy.successes
                } else {
                    self.policy.failures
                };
                if self.streak >= threshold {
                    self.health.unhealthy.store(!success, Ordering::Relaxed);
                    self.streak = 0;
                }
            }
        }
        self.runs = self.runs.wrapping_add(1);
        let jitter = crate::balance::mix(self.seed ^ self.runs) % (self.policy.interval_ms / 4);
        self.next =
            tokio::time::Instant::now() + Duration::from_millis(self.policy.interval_ms + jitter);
    }

    #[cfg(test)]
    pub(crate) async fn run_once_for_test(&mut self, limit: &tokio::sync::Semaphore) {
        self.run(limit).await;
    }

    pub(crate) async fn run_generation(mut probes: Vec<Self>, limit: Arc<tokio::sync::Semaphore>) {
        use futures_util::{stream, StreamExt};
        while let Some(next) = probes.iter().map(|probe| probe.next).min() {
            tokio::time::sleep_until(next).await;
            let now = tokio::time::Instant::now();
            stream::iter(probes.iter_mut().filter(|probe| probe.next <= now))
                .for_each_concurrent(16, |probe| probe.run(&limit))
                .await;
        }
    }
}

pub(crate) fn local_socket_exhaustion(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

pub(crate) fn probe_result(result: Result<()>) -> Option<bool> {
    match result {
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(local_socket_exhaustion) =>
        {
            None
        }
        result => Some(result.is_ok()),
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub failures: u16,
    #[serde(deserialize_with = "crate::config::milliseconds")]
    pub max_backoff_ms: u64,
    pub eject_on_gateway_status: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            failures: 2,
            max_backoff_ms: 30_000,
            eject_on_gateway_status: false,
        }
    }
}

impl Settings {
    pub(crate) fn validate(&self, base_ms: u64) -> Result<()> {
        ensure!(
            (1..=100).contains(&self.failures)
                && (base_ms..=300_000).contains(&self.max_backoff_ms),
            "invalid upstream resilience threshold or backoff"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectSettings {
    pub failures: u16,
    #[serde(deserialize_with = "crate::config::milliseconds")]
    pub backoff_ms: u64,
    #[serde(deserialize_with = "crate::config::milliseconds")]
    pub max_backoff_ms: u64,
}

impl ConnectSettings {
    fn settings(&self) -> Settings {
        Settings {
            failures: self.failures,
            max_backoff_ms: self.max_backoff_ms,
            eject_on_gateway_status: false,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (10..=60_000).contains(&self.backoff_ms),
            "invalid connection backoff"
        );
        self.settings().validate(self.backoff_ms)
    }

    pub(crate) fn compile(&self, seed: u64) -> Arc<Circuit> {
        Circuit::new(
            self.settings(),
            self.backoff_ms,
            seed ^ u64::from(std::process::id()),
        )
    }
}

#[derive(Default)]
struct State {
    epoch: u64,
    failures: u16,
    ejections: u32,
    next_attempt: Option<Instant>,
    recovery_inflight: bool,
}

pub(crate) struct Circuit {
    settings: Settings,
    base_ms: u64,
    seed: u64,
    state: Mutex<State>,
}

pub(crate) struct Attempt {
    circuit: Arc<Circuit>,
    epoch: u64,
    recovery: bool,
    finished: bool,
}

impl Circuit {
    pub(crate) fn new(settings: Settings, base_ms: u64, seed: u64) -> Arc<Self> {
        Arc::new(Self {
            settings,
            base_ms,
            seed,
            state: Mutex::new(State::default()),
        })
    }

    pub(crate) fn eligible(&self, now: Instant) -> bool {
        let state = self.state.lock().unwrap();
        !state.recovery_inflight && state.next_attempt.is_none_or(|time| now >= time)
    }

    pub(crate) fn begin(self: &Arc<Self>, now: Instant) -> Option<Attempt> {
        let mut state = self.state.lock().unwrap();
        if state.recovery_inflight || state.next_attempt.is_some_and(|time| now < time) {
            return None;
        }
        let recovery = state.next_attempt.is_some();
        state.recovery_inflight = recovery;
        Some(Attempt {
            circuit: self.clone(),
            epoch: state.epoch,
            recovery,
            finished: false,
        })
    }
}

impl Attempt {
    pub(crate) fn finish(mut self, success: bool, now: Instant) {
        self.finished = true;
        let mut state = self.circuit.state.lock().unwrap();
        if state.epoch != self.epoch {
            return;
        }
        state.recovery_inflight = false;
        if success {
            state.failures = 0;
            if self.recovery {
                *state = State {
                    epoch: state.epoch.wrapping_add(1),
                    ..State::default()
                };
            }
            return;
        }
        state.failures += 1;
        if self.recovery || state.failures >= self.circuit.settings.failures {
            state.failures = 0;
            state.epoch = state.epoch.wrapping_add(1);
            let cap = self
                .circuit
                .base_ms
                .saturating_mul(1 << state.ejections.min(20))
                .min(self.circuit.settings.max_backoff_ms);
            let floor = cap.div_ceil(2);
            let jitter = crate::balance::mix(self.circuit.seed ^ state.epoch) % (cap - floor + 1);
            state.next_attempt = Some(now + Duration::from_millis(floor + jitter));
            state.ejections = state.ejections.saturating_add(1);
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if self.recovery && !self.finished {
            let mut state = self.circuit.state.lock().unwrap();
            if state.epoch == self.epoch {
                state.recovery_inflight = false;
                // Cancellation says nothing about backend health. Delay another
                // probe so client churn cannot bypass the reconnection gate.
                state.next_attempt =
                    Some(Instant::now() + Duration::from_millis(self.circuit.base_ms));
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetrySettings {
    pub rate: u32,
    pub concurrent: usize,
}

impl RetrySettings {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=1000).contains(&self.rate) && (1..=128).contains(&self.concurrent),
            "invalid upstream retry budget"
        );
        Ok(())
    }
}

/// An acquisition failure precedes the handoff of any application bytes.
pub(crate) struct BeforeTransmission;

impl BeforeTransmission {
    pub(crate) fn can_fail_over(
        self,
        method: &hyper::Method,
        body_is_replayable: bool,
        deadline: tokio::time::Instant,
    ) -> bool {
        body_is_replayable
            && matches!(
                *method,
                hyper::Method::GET | hyper::Method::HEAD | hyper::Method::OPTIONS
            )
            && tokio::time::Instant::now() < deadline
    }
}

pub(crate) struct RetryBudget {
    slots: Arc<tokio::sync::Semaphore>,
    balance: Mutex<(Instant, f64)>,
    rate: f64,
    burst: f64,
}

impl RetryBudget {
    pub(crate) fn new(settings: &RetrySettings) -> Self {
        let burst = f64::from(settings.rate.min(settings.concurrent as u32));
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(settings.concurrent)),
            balance: Mutex::new((Instant::now(), burst)),
            rate: f64::from(settings.rate),
            burst,
        }
    }

    pub(crate) fn take(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.slots.clone().try_acquire_owned().ok()?;
        let mut balance = self.balance.lock().unwrap();
        let remaining = (balance.1 + balance.0.elapsed().as_secs_f64() * self.rate).min(self.burst);
        *balance = (Instant::now(), remaining);
        if remaining < 1.0 {
            return None;
        }
        balance.1 -= 1.0;
        Some(permit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquisition_failover_requires_safe_method_replay_and_time() {
        use hyper::Method;
        let now = tokio::time::Instant::now();
        let next = now + Duration::from_secs(1);
        assert!(BeforeTransmission.can_fail_over(&Method::GET, true, next));
        assert!(!BeforeTransmission.can_fail_over(&Method::GET, false, next));
        assert!(!BeforeTransmission.can_fail_over(&Method::GET, true, now));
        assert!(!BeforeTransmission.can_fail_over(&Method::POST, true, next));
    }

    #[test]
    fn stale_completions_cannot_close_breaker_and_only_one_probe_enters() {
        let now = Instant::now();
        let circuit = Circuit::new(Settings::default(), 100, 8);
        let stale = circuit.begin(now).unwrap();
        circuit.begin(now).unwrap().finish(false, now);
        assert!(circuit.eligible(now));
        circuit.begin(now).unwrap().finish(false, now);
        stale.finish(true, now);
        assert!(!circuit.eligible(now));
        let next = now + Duration::from_millis(100);
        let recovery = circuit.begin(next).unwrap();
        assert!(circuit.begin(next).is_none());
        recovery.finish(false, next);
        assert!(!circuit.eligible(next + Duration::from_millis(99)));
        let next = next + Duration::from_millis(200);
        circuit.begin(next).unwrap().finish(true, next);
        assert!(circuit.eligible(next));
        assert_eq!(circuit.state.lock().unwrap().ejections, 0);
    }

    #[test]
    fn cancelled_recovery_delays_and_releases_probe() {
        let circuit = Circuit::new(
            Settings {
                failures: 1,
                ..Settings::default()
            },
            100,
            5,
        );
        let now = Instant::now();
        circuit.begin(now).unwrap().finish(false, now);
        drop(circuit.begin(now + Duration::from_millis(100)).unwrap());
        let after = circuit.state.lock().unwrap().next_attempt.unwrap();
        assert!(!circuit.eligible(after - Duration::from_millis(1)));
        assert!(circuit.begin(after).is_some());
    }
}
