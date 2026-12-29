//! Freshness and fork detection from other devices' head attestations (DR-136,
//! `docs/head-attestations.md` §3).
//!
//! The server stores and serves the attestations, so it can drop, withhold or roll them back.
//! [`check_attestations`] therefore only acts on signed content: an attestation that doesn't
//! verify against a trusted device key is dropped (counted, never an alarm, or the server could
//! raise one with garbage), and the newest verified attestation per device is remembered so an
//! older one served later proves nothing.

use std::collections::BTreeMap;

use oxisoft_drive_crypto::sign::VerifyingKey;
use oxisoft_drive_proto::api::Head;
use oxisoft_drive_proto::{
    CollectionId, Commit, CommitHash, DEVICE_FORMAT, DeviceId, HeadAttestation, ProtoError, Seq,
    Signed, verify_chain,
};

use crate::traits::Attested;

/// Evidence that the server serves this device a different chain than another trusted device
/// signed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alarm {
    /// Another device signed a different hash at a sequence number this device verified: the
    /// server serves (at least) two chains.
    Fork {
        /// The attesting device.
        device: DeviceId,
        /// The sequence number both chains have.
        seq: Seq,
        /// The hash the other device signed.
        attested: CommitHash,
        /// The hash this device verified at `seq`.
        ours: CommitHash,
    },
    /// Another device signed a head the server still doesn't serve this device after a second
    /// refresh: the server withholds commits.
    Withheld {
        /// The attesting device.
        device: DeviceId,
        /// The sequence number it signed.
        seq: Seq,
        /// This device's head (`None` = no commits yet).
        ours: Option<Seq>,
    },
}

/// What [`check_attestations`] works on, for one collection.
#[derive(Debug, Clone, Copy)]
pub struct AttestInput<'a> {
    /// The collection.
    pub collection: CollectionId,
    /// This device: its own attestations prove nothing about the others.
    pub own: DeviceId,
    /// This device's verified head.
    pub head: Option<Head>,
    /// The hash of every commit this device verified, by sequence number.
    pub chain: &'a BTreeMap<Seq, CommitHash>,
    /// The newest verified attestation remembered per device.
    pub remembered: &'a BTreeMap<DeviceId, Attested>,
    /// Trusted devices (revoked and unknown ones are not in it).
    pub trusted: &'a BTreeMap<DeviceId, VerifyingKey>,
    /// Now, by this device's clock (milliseconds since the Unix epoch).
    pub now_ms: u64,
    /// Whether this check follows the extra refresh a device ahead asked for: only then is a
    /// head above this device's own withholding, before it is an honest race.
    pub retried: bool,
}

/// The verdict of one check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttestReport {
    /// Fork or withholding evidence; non-empty = halt the collection.
    pub alarms: Vec<Alarm>,
    /// Devices that signed a head above this device's (only when not `retried` and no alarm):
    /// refresh once more, then check again with `retried`.
    pub ahead: Vec<DeviceId>,
    /// Sequence numbers at or below the own head missing from `chain` (an index older than
    /// DR-136): backfill them, then check again. No fork verdict is possible for them before.
    pub missing: Vec<Seq>,
    /// Newly verified attestations to remember (newer than the remembered ones).
    pub remember: Vec<(DeviceId, Attested)>,
    /// When another device last confirmed this device's head (its signing time, clamped to
    /// now): the freshness of this device's view. `None` = nobody confirmed it.
    pub confirmed_ms: Option<u64>,
    /// Fetched attestations that are garbage (bad signature, untrusted device, another
    /// collection, unknown format); for the log only. This device's own attestations and ones
    /// not newer than the evidence already held are expected on every healthy pass and are not
    /// counted.
    pub dropped: usize,
}

impl AttestReport {
    /// Milliseconds since another device confirmed this device's head.
    #[must_use]
    pub fn age_ms(&self, now_ms: u64) -> Option<u64> {
        self.confirmed_ms.map(|at| now_ms.saturating_sub(at))
    }
}

/// What one fetched attestation is worth.
enum Fetched {
    /// Verified evidence from another trusted device.
    Evidence(DeviceId, Attested),
    /// Claims to be this device's own: proves nothing about the others, and the server serves
    /// it back on every pass, so it is skipped without counting.
    Own,
    /// No evidence (see [`AttestReport::dropped`]).
    Garbage,
}

/// Verifies one fetched attestation.
fn verify(signed: &Signed<HeadAttestation>, input: &AttestInput<'_>) -> Fetched {
    match signed.decode_unverified() {
        Ok(claimed) if claimed.device == input.own => Fetched::Own,
        Ok(_) => verify_other(signed, input).map_or(Fetched::Garbage, |(device, attested)| {
            Fetched::Evidence(device, attested)
        }),
        Err(_) => Fetched::Garbage,
    }
}

/// Verifies an attestation claiming another device; `None` if it is no evidence.
fn verify_other(
    signed: &Signed<HeadAttestation>,
    input: &AttestInput<'_>,
) -> Option<(DeviceId, Attested)> {
    let claimed = signed.decode_unverified().ok()?;
    let key = input
        .trusted
        .get(&claimed.device)
        .filter(|key| DeviceId::from_key(key) == claimed.device)?;
    let stated = signed.verify(key).ok()?;
    if stated.format != DEVICE_FORMAT
        || stated.collection != input.collection
        || stated.device != claimed.device
    {
        return None;
    }
    Some((
        stated.device,
        Attested {
            seq: stated.seq,
            hash: stated.hash,
            time_ms: stated.time_ms,
        },
    ))
}

/// Compares the other trusted devices' signed heads with this device's chain (design §3).
///
/// Per device the newest of (fetched, remembered) counts. At or below the own head its hash
/// must equal the own chain's hash at that seq, else [`Alarm::Fork`]. Above the own head the
/// server owes this device commits: first an extra refresh ([`AttestReport::ahead`]), on the
/// retried check [`Alarm::Withheld`].
#[must_use]
pub fn check_attestations(
    input: &AttestInput<'_>,
    fetched: &[Signed<HeadAttestation>],
) -> AttestReport {
    let mut report = AttestReport::default();
    // Remembered evidence of devices no longer trusted (revoked) counts no more.
    let mut newest: BTreeMap<DeviceId, Attested> = input
        .remembered
        .iter()
        .filter(|(device, _)| **device != input.own && input.trusted.contains_key(*device))
        .map(|(device, attested)| (*device, *attested))
        .collect();
    let mut fresh: BTreeMap<DeviceId, Attested> = BTreeMap::new();
    for signed in fetched {
        let (device, attested) = match verify(signed, input) {
            Fetched::Evidence(device, attested) => (device, attested),
            Fetched::Own => continue,
            Fetched::Garbage => {
                report.dropped += 1;
                continue;
            }
        };
        // Not newer than what is held (remembered or fetched earlier): nothing new, not garbage.
        if newest
            .get(&device)
            .is_none_or(|known| attested.newer_than(known))
        {
            newest.insert(device, attested);
            fresh.insert(device, attested);
        }
    }
    report.remember = fresh.into_iter().collect();

    let own_seq = input.head.map(|head| head.seq);
    for (device, attested) in &newest {
        if own_seq.is_some_and(|own| attested.seq <= own) {
            match input.chain.get(&attested.seq) {
                Some(ours) if *ours != attested.hash => report.alarms.push(Alarm::Fork {
                    device: *device,
                    seq: attested.seq,
                    attested: attested.hash,
                    ours: *ours,
                }),
                Some(_) => {}
                None => report.missing.push(attested.seq),
            }
        } else if input.retried {
            report.alarms.push(Alarm::Withheld {
                device: *device,
                seq: attested.seq,
                ours: own_seq,
            });
        } else {
            report.ahead.push(*device);
        }
    }
    report.missing.sort_unstable();
    report.missing.dedup();
    if !report.alarms.is_empty() {
        report.ahead.clear();
    }

    report.confirmed_ms = input.head.and_then(|head| {
        newest
            .values()
            .filter(|attested| attested.seq == head.seq && attested.hash == head.hash)
            .map(|attested| attested.time_ms.min(input.now_ms))
            .max()
    });
    report
}

/// Why a backfill was refused.
#[derive(Debug, thiserror::Error)]
pub enum BackfillError {
    /// The commits don't form a valid chain from the start.
    #[error("backfill chain: {0}")]
    Chain(#[from] ProtoError),
    /// The chain doesn't reach the anchor or ends at another hash there.
    #[error("backfill does not end at the recorded commit {0}")]
    Anchor(Seq),
}

/// The chain hashes below `anchor` for an index created before DR-136 (design §2).
///
/// `commits` are the collection's commits from seq 1 up to and including `anchor.seq`, as
/// the server served them. They must verify as a chain from the start (signatures by trusted
/// devices, links, sequence numbers) and end exactly at the commit this device already
/// verified (`anchor`, its first recorded chain entry): only then are the hashes below it
/// the chain this device saw. Returns every `seq -> hash` from 1 to `anchor.seq`.
///
/// # Errors
///
/// [`BackfillError::Chain`] for a broken chain, [`BackfillError::Anchor`] when it doesn't
/// end at the anchor.
pub fn backfill_chain(
    collection: CollectionId,
    commits: &[Commit],
    anchor: Head,
    device_key: impl Fn(&DeviceId) -> Option<VerifyingKey>,
) -> Result<Vec<Head>, BackfillError> {
    let headers = verify_chain(collection, None, commits, device_key)?;
    let ends_at_anchor = headers.last().map(|header| header.seq) == Some(anchor.seq)
        && commits.last().map(Commit::hash) == Some(anchor.hash);
    if !ends_at_anchor {
        return Err(BackfillError::Anchor(anchor.seq));
    }
    Ok(headers
        .iter()
        .zip(commits)
        .map(|(header, commit)| Head {
            seq: header.seq,
            hash: commit.hash(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxisoft_drive_crypto::hash;
    use oxisoft_drive_crypto::sign::SigningKey;
    use oxisoft_drive_proto::CommitDraft;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    const NOW: u64 = 1_000_000;

    struct Device {
        key: SigningKey,
        id: DeviceId,
    }

    fn device(seed: u8) -> Device {
        let key = SigningKey::generate(&mut ChaCha20Rng::from_seed([seed; 32]));
        let id = DeviceId::from_key(&key.verifying_key());
        Device { key, id }
    }

    fn collection() -> CollectionId {
        CollectionId::random(&mut ChaCha20Rng::from_seed([50; 32]))
    }

    fn h(seq: Seq, branch: u8) -> CommitHash {
        CommitHash(hash::hash(&[&seq.to_le_bytes()[..], &[branch]].concat()))
    }

    /// The honest chain 1..=len.
    fn chain(len: Seq) -> BTreeMap<Seq, CommitHash> {
        (1..=len).map(|seq| (seq, h(seq, 0))).collect()
    }

    fn statement(by: &Device, seq: Seq, hash: CommitHash, time_ms: u64) -> HeadAttestation {
        HeadAttestation {
            format: DEVICE_FORMAT,
            collection: collection(),
            seq,
            hash,
            device: by.id,
            time_ms,
        }
    }

    fn attest(by: &Device, seq: Seq, hash: CommitHash, time_ms: u64) -> Signed<HeadAttestation> {
        Signed::sign(&by.key, &statement(by, seq, hash, time_ms))
    }

    struct World {
        me: Device,
        a: Device,
        b: Device,
        trusted: BTreeMap<DeviceId, VerifyingKey>,
        chain: BTreeMap<Seq, CommitHash>,
        remembered: BTreeMap<DeviceId, Attested>,
    }

    fn world(len: Seq) -> World {
        let (me, a, b) = (device(1), device(2), device(3));
        let trusted = [&me, &a, &b]
            .iter()
            .map(|d| (d.id, d.key.verifying_key()))
            .collect();
        World {
            me,
            a,
            b,
            trusted,
            chain: chain(len),
            remembered: BTreeMap::new(),
        }
    }

    impl World {
        fn input(&self, retried: bool) -> AttestInput<'_> {
            let head = self.chain.last_key_value().map(|(seq, hash)| Head {
                seq: *seq,
                hash: *hash,
            });
            AttestInput {
                collection: collection(),
                own: self.me.id,
                head,
                chain: &self.chain,
                remembered: &self.remembered,
                trusted: &self.trusted,
                now_ms: NOW,
                retried,
            }
        }

        fn check(&self, fetched: &[Signed<HeadAttestation>]) -> AttestReport {
            check_attestations(&self.input(false), fetched)
        }
    }

    #[test]
    fn equal_heads_confirm_with_the_newest_time() {
        let w = world(5);
        let report = w.check(&[attest(&w.a, 5, h(5, 0), 700), attest(&w.b, 5, h(5, 0), 900)]);
        assert!(report.alarms.is_empty() && report.ahead.is_empty() && report.missing.is_empty());
        assert_eq!(report.confirmed_ms, Some(900));
        assert_eq!(report.age_ms(NOW), Some(NOW - 900));
        assert_eq!(report.remember.len(), 2);
        assert_eq!(report.dropped, 0);
    }

    #[test]
    fn a_lagging_device_on_the_same_chain_confirms_nothing_and_raises_nothing() {
        let w = world(5);
        let report = w.check(&[attest(&w.a, 3, h(3, 0), 900)]);
        assert_eq!(report.alarms, []);
        assert_eq!(report.ahead, []);
        assert_eq!(report.confirmed_ms, None);
        assert_eq!(report.age_ms(NOW), None);
        assert_eq!(report.remember.len(), 1);
    }

    #[test]
    fn a_different_hash_at_a_known_seq_is_a_fork() {
        let w = world(5);
        let report = w.check(&[attest(&w.a, 4, h(4, 1), 900), attest(&w.b, 5, h(5, 0), 800)]);
        assert_eq!(
            report.alarms,
            [Alarm::Fork {
                device: w.a.id,
                seq: 4,
                attested: h(4, 1),
                ours: h(4, 0),
            }]
        );
        // The honest device still confirms the head; the alarm halts anyway.
        assert_eq!(report.confirmed_ms, Some(800));
    }

    #[test]
    fn a_fork_at_our_head_seq_confirms_nothing() {
        let w = world(5);
        // Same seq as our head, other hash: a fork, never a confirmation of our head.
        let report = w.check(&[attest(&w.a, 5, h(5, 1), 900), attest(&w.b, 5, h(5, 0), 800)]);
        assert_eq!(
            report.alarms,
            [Alarm::Fork {
                device: w.a.id,
                seq: 5,
                attested: h(5, 1),
                ours: h(5, 0),
            }]
        );
        assert_eq!(report.confirmed_ms, Some(800));
        let report = w.check(&[attest(&w.a, 5, h(5, 1), 900)]);
        assert_eq!(report.confirmed_ms, None);
    }

    #[test]
    fn a_head_above_ours_asks_for_one_more_refresh_then_is_withheld() {
        let w = world(5);
        let fetched = [attest(&w.a, 7, h(7, 0), 900)];
        let first = w.check(&fetched);
        assert_eq!(first.alarms, []);
        assert_eq!(first.ahead, [w.a.id]);
        let second = check_attestations(&w.input(true), &fetched);
        assert_eq!(
            second.alarms,
            [Alarm::Withheld {
                device: w.a.id,
                seq: 7,
                ours: Some(5),
            }]
        );
        assert_eq!(second.ahead, []);
    }

    #[test]
    fn the_race_resolves_when_the_second_refresh_brings_the_commits() {
        let mut w = world(5);
        let fetched = [attest(&w.a, 7, h(7, 0), 900)];
        assert_eq!(w.check(&fetched).ahead, [w.a.id]);
        w.chain = chain(7);
        let report = check_attestations(&w.input(true), &fetched);
        assert_eq!(report.alarms, []);
        assert_eq!(report.confirmed_ms, Some(900));
    }

    #[test]
    fn a_device_without_commits_is_owed_every_attested_head() {
        let mut w = world(0);
        w.chain.clear();
        let fetched = [attest(&w.a, 1, h(1, 0), 900)];
        assert_eq!(w.check(&fetched).ahead, [w.a.id]);
        let report = check_attestations(&w.input(true), &fetched);
        assert_eq!(
            report.alarms,
            [Alarm::Withheld {
                device: w.a.id,
                seq: 1,
                ours: None,
            }]
        );
        assert_eq!(report.confirmed_ms, None);
    }

    #[test]
    fn an_alarm_clears_the_refresh_request() {
        let w = world(5);
        let report = w.check(&[attest(&w.a, 2, h(2, 9), 900), attest(&w.b, 8, h(8, 0), 900)]);
        assert_eq!(report.alarms.len(), 1);
        assert_eq!(report.ahead, []);
    }

    #[test]
    fn what_is_no_evidence_is_dropped_without_an_alarm() {
        let w = world(5);
        let stranger = device(9);
        let mut other_collection = statement(&w.a, 4, h(4, 1), 900);
        other_collection.collection = CollectionId::random(&mut ChaCha20Rng::from_seed([51; 32]));
        let mut newer_format = statement(&w.a, 4, h(4, 1), 900);
        newer_format.format = DEVICE_FORMAT + 1;
        let fetched = [
            // Signed by b's key but claiming to be a's.
            Signed::sign(&w.b.key, &statement(&w.a, 4, h(4, 1), 900)),
            // A device nobody trusts (unknown or revoked).
            attest(&stranger, 4, h(4, 1), 900),
            Signed::sign(&w.a.key, &other_collection),
            Signed::sign(&w.a.key, &newer_format),
        ];
        let report = w.check(&fetched);
        assert_eq!(
            report,
            AttestReport {
                dropped: 4,
                ..AttestReport::default()
            }
        );
    }

    #[test]
    fn own_and_already_known_attestations_are_not_counted_as_garbage() {
        let mut w = world(5);
        w.remembered.insert(
            w.a.id,
            Attested {
                seq: 5,
                hash: h(5, 0),
                time_ms: 900,
            },
        );
        // What a healthy pass fetches: this device's own head and a's unchanged one.
        let report = w.check(&[
            attest(&w.me, 5, h(5, 0), 950),
            attest(&w.a, 5, h(5, 0), 900),
        ]);
        assert_eq!(
            report,
            AttestReport {
                confirmed_ms: Some(900),
                ..AttestReport::default()
            }
        );
    }

    #[test]
    fn a_device_key_that_does_not_match_its_id_is_no_evidence() {
        let mut w = world(5);
        // The trusted map pairs a's ID with b's key: a signature by b claiming a counts not.
        let b_key = w.b.key.verifying_key();
        w.trusted.insert(w.a.id, b_key);
        let forged = Signed::sign(&w.b.key, &statement(&w.a, 4, h(4, 1), 900));
        assert_eq!(w.check(&[forged]).dropped, 1);
    }

    #[test]
    fn a_rolled_back_attestation_keeps_the_remembered_evidence() {
        let mut w = world(5);
        w.remembered.insert(
            w.a.id,
            Attested {
                seq: 5,
                hash: h(5, 0),
                time_ms: 900,
            },
        );
        // The server serves a's older statement: ignored, the remembered one still confirms.
        let report = w.check(&[attest(&w.a, 3, h(3, 0), 500)]);
        assert_eq!(report.dropped, 0);
        assert_eq!(report.remember, []);
        assert_eq!(report.confirmed_ms, Some(900));
        // And the same statement again is nothing new either.
        assert_eq!(w.check(&[attest(&w.a, 5, h(5, 0), 900)]).remember, []);
    }

    #[test]
    fn remembered_evidence_alone_still_raises_a_fork() {
        let mut w = world(5);
        w.remembered.insert(
            w.a.id,
            Attested {
                seq: 4,
                hash: h(4, 1),
                time_ms: 900,
            },
        );
        // The server now hides a's attestation; the remembered one is still evidence.
        assert_eq!(w.check(&[]).alarms.len(), 1);
    }

    #[test]
    fn a_revoked_device_s_remembered_evidence_counts_no_more() {
        let mut w = world(5);
        w.remembered.insert(
            w.a.id,
            Attested {
                seq: 4,
                hash: h(4, 1),
                time_ms: 900,
            },
        );
        w.remembered.insert(
            w.me.id,
            Attested {
                seq: 4,
                hash: h(4, 1),
                time_ms: 900,
            },
        );
        w.trusted.remove(&w.a.id);
        assert_eq!(w.check(&[]), AttestReport::default());
    }

    #[test]
    fn a_newer_confirmation_of_the_same_head_is_remembered() {
        let mut w = world(5);
        w.remembered.insert(
            w.a.id,
            Attested {
                seq: 5,
                hash: h(5, 0),
                time_ms: 900,
            },
        );
        let report = w.check(&[attest(&w.a, 5, h(5, 0), 950)]);
        assert_eq!(
            report.remember,
            [(
                w.a.id,
                Attested {
                    seq: 5,
                    hash: h(5, 0),
                    time_ms: 950,
                }
            )]
        );
        assert_eq!(report.dropped, 0);
        assert_eq!(report.confirmed_ms, Some(950));
    }

    #[test]
    fn a_time_in_the_future_counts_as_now() {
        let w = world(5);
        let report = w.check(&[attest(&w.a, 5, h(5, 0), NOW + 60_000)]);
        assert_eq!(report.confirmed_ms, Some(NOW));
        assert_eq!(report.age_ms(NOW), Some(0));
    }

    #[test]
    fn seqs_missing_from_an_old_index_are_listed_for_backfill() {
        let mut w = world(5);
        w.chain.retain(|seq, _| *seq >= 4);
        let report = w.check(&[attest(&w.a, 2, h(2, 1), 900), attest(&w.b, 2, h(2, 0), 900)]);
        assert_eq!(report.alarms, []);
        assert_eq!(report.missing, [2]);
    }

    #[test]
    fn the_newest_fetched_statement_of_a_device_wins() {
        let w = world(5);
        let report = w.check(&[attest(&w.a, 3, h(3, 0), 500), attest(&w.a, 5, h(5, 0), 900)]);
        assert_eq!(report.confirmed_ms, Some(900));
        assert_eq!(report.remember.len(), 1);
        assert_eq!(report.remember[0].1.seq, 5);
        // Order doesn't matter: the older one after the newer is ignored (not garbage).
        let report = w.check(&[attest(&w.a, 5, h(5, 0), 900), attest(&w.a, 3, h(3, 0), 500)]);
        assert_eq!(report.dropped, 0);
        assert_eq!(report.remember[0].1.seq, 5);
    }

    fn commits(by: &Device, len: Seq, fork_at: Option<Seq>) -> Vec<Commit> {
        let mut out: Vec<Commit> = Vec::new();
        for seq in 1..=len {
            let draft = CommitDraft {
                collection: collection(),
                seq,
                prev: out.last().map(Commit::hash),
                epoch: 1,
                time_ms: if fork_at == Some(seq) { 7 } else { 1000 * seq },
            };
            out.push(Commit::create(&by.key, &draft, &[]));
        }
        out
    }

    fn keys(w: &World) -> impl Fn(&DeviceId) -> Option<VerifyingKey> + '_ {
        |id| w.trusted.get(id).cloned()
    }

    #[test]
    fn backfill_returns_the_verified_hashes_up_to_the_anchor() {
        let w = world(0);
        let chain = commits(&w.a, 4, None);
        let anchor = Head {
            seq: 4,
            hash: chain[3].hash(),
        };
        let heads = backfill_chain(collection(), &chain, anchor, keys(&w)).unwrap();
        assert_eq!(
            heads,
            chain
                .iter()
                .zip(1..)
                .map(|(commit, seq)| Head {
                    seq,
                    hash: commit.hash(),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn backfill_refuses_a_chain_that_misses_the_anchor() {
        let w = world(0);
        let honest = commits(&w.a, 4, None);
        let anchor = Head {
            seq: 4,
            hash: honest[3].hash(),
        };
        // Another history of the same length: valid on its own, ends elsewhere.
        let other = commits(&w.a, 4, Some(2));
        assert!(matches!(
            backfill_chain(collection(), &other, anchor, keys(&w)),
            Err(BackfillError::Anchor(4))
        ));
        // Too short, too long, empty.
        assert!(matches!(
            backfill_chain(collection(), &honest[..3], anchor, keys(&w)),
            Err(BackfillError::Anchor(4))
        ));
        let longer = commits(&w.a, 5, None);
        assert!(matches!(
            backfill_chain(collection(), &longer, anchor, keys(&w)),
            Err(BackfillError::Anchor(4))
        ));
        assert!(matches!(
            backfill_chain(collection(), &[], anchor, keys(&w)),
            Err(BackfillError::Anchor(4))
        ));
    }

    #[test]
    fn backfill_refuses_a_broken_or_untrusted_chain() {
        let w = world(0);
        let mut chain = commits(&w.a, 4, None);
        let anchor = Head {
            seq: 4,
            hash: chain[3].hash(),
        };
        let stranger = device(9);
        let foreign = commits(&stranger, 4, None);
        assert!(matches!(
            backfill_chain(collection(), &foreign, anchor, keys(&w)),
            Err(BackfillError::Chain(_))
        ));
        chain.remove(1);
        assert!(matches!(
            backfill_chain(collection(), &chain, anchor, keys(&w)),
            Err(BackfillError::Chain(_))
        ));
    }
}
