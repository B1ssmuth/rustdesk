pub(super) struct PendingProbe<Timestamp> {
    pub(super) sent_at: Timestamp,
    corporate_admitted: bool,
}

impl<Timestamp> PendingProbe<Timestamp> {
    pub(super) fn start(
        pending: &mut Option<Self>,
        sent_at: Timestamp,
        corporate_admitted: bool,
    ) -> bool {
        // Corporate clients discard probes before PeerInfo. Start a new probe
        // after admission even when the previous probe is still pending.
        if pending
            .as_ref()
            .is_some_and(|probe| probe.corporate_admitted == corporate_admitted)
        {
            return false;
        }
        *pending = Some(Self {
            sent_at,
            corporate_admitted,
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corporate_probes_resume_after_admission_on_each_connection() {
        // Both the original connection and a fresh reconnect may lose the
        // first probe while exchanging the corporate challenge and grant.
        for connected_at in [0, 180] {
            let mut probe = None;
            assert!(PendingProbe::start(&mut probe, connected_at, false));
            assert!(!PendingProbe::start(&mut probe, connected_at + 1, false));

            let admitted_at = connected_at + 2;
            assert!(PendingProbe::start(&mut probe, admitted_at, true));
            assert!(!PendingProbe::start(&mut probe, admitted_at + 1, true));
            assert_eq!(probe.take().unwrap().sent_at, admitted_at);

            // An idle desktop has only probe replies, including after the
            // grant and the 30-second transport inactivity window have passed.
            for now in admitted_at + 2..admitted_at + 120 {
                assert!(PendingProbe::start(&mut probe, now, true));
                assert_eq!(probe.take().unwrap().sent_at, now);
            }
        }
    }
}
