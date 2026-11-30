use std::pin::Pin;
use tokio::time::{sleep_until, Instant, Sleep};

pub(super) enum FrameTimer {
    Deferred(Instant),
    Armed(Pin<Box<Sleep>>),
}

impl FrameTimer {
    pub(super) fn new(deadline: Instant, complete_upload: bool) -> Self {
        if complete_upload {
            Self::Deferred(deadline)
        } else {
            Self::Armed(Box::pin(sleep_until(deadline)))
        }
    }

    pub(super) fn as_mut(&mut self) -> Pin<&mut Sleep> {
        if let Self::Deferred(deadline) = self {
            *self = Self::Armed(Box::pin(sleep_until(*deadline)));
        }
        match self {
            Self::Armed(timer) => timer.as_mut(),
            Self::Deferred(_) => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn late_first_poll_keeps_the_original_expired_deadline() {
        let original = Instant::now() - Duration::from_secs(1);
        let mut timer = FrameTimer::new(original, true);
        assert!(matches!(timer, FrameTimer::Deferred(_)));
        assert_eq!(timer.as_mut().deadline(), original);
        tokio::time::timeout(Duration::from_millis(100), timer.as_mut())
            .await
            .expect("the original deadline has already passed");
        assert!(matches!(
            FrameTimer::new(original, false),
            FrameTimer::Armed(_)
        ));
    }
}
