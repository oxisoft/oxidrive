use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use oxisoft_drive_crypto::keys::{AccountKey, DeviceIdentity};
use oxisoft_drive_crypto::sign::SigningKey;
use oxisoft_drive_proto::api::WipeOrder;
use oxisoft_drive_proto::{CertificateHash, DeviceCertificate, DeviceEntry, Signed};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::*;

/// Runs a future whose every await is ready at once (the fake wiper never waits).
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the fake wiper never waits"),
    }
}

/// Records every step; fails the step named in `fail` once.
#[derive(Default)]
struct FakeWiper {
    steps: Mutex<Vec<&'static str>>,
    pending: Mutex<Option<WipeScope>>,
    fail: Mutex<Option<&'static str>>,
    sandbox: bool,
}

impl FakeWiper {
    fn step(&self, name: &'static str) -> Result<(), String> {
        let mut fail = self.fail.lock().unwrap();
        if *fail == Some(name) {
            *fail = None;
            return Err(format!("{name} failed"));
        }
        self.steps.lock().unwrap().push(name);
        Ok(())
    }

    fn steps(&self) -> Vec<&'static str> {
        self.steps.lock().unwrap().clone()
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "the fake does its work at once; the trait is async for real stores"
)]
impl Wiper for FakeWiper {
    async fn begin(&self, scope: WipeScope) -> Result<(), String> {
        self.step("begin")?;
        *self.pending.lock().unwrap() = Some(scope);
        Ok(())
    }
    async fn pending(&self) -> Result<Option<WipeScope>, String> {
        Ok(*self.pending.lock().unwrap())
    }
    async fn erase_keys(&self) -> Result<(), String> {
        self.step("keys")
    }
    async fn erase_index(&self) -> Result<(), String> {
        self.step("index")
    }
    async fn erase_cache(&self) -> Result<(), String> {
        self.step("cache")
    }
    async fn erase_files(&self) -> Result<(), String> {
        self.step("files")
    }
    fn files_in_sandbox(&self) -> bool {
        self.sandbox
    }
    async fn finish(&self) -> Result<(), String> {
        self.step("finish")?;
        *self.pending.lock().unwrap() = None;
        Ok(())
    }
}

struct Device {
    identity: DeviceIdentity,
    signed: Signed<DeviceCertificate>,
    id: DeviceId,
}

struct World {
    rng: ChaCha20Rng,
    account: AccountId,
    account_key: SigningKey,
    laptop: Device,
    phone: Device,
    tablet: Device,
}

fn device(rng: &mut ChaCha20Rng, account: AccountId, key: &SigningKey, name: &str) -> Device {
    let identity = DeviceIdentity::generate(rng);
    let certificate = DeviceCertificate::new(
        account,
        (identity.verifying_key(), identity.kem_public_key()),
        name,
        &AccountKey::generate(rng, 0).meta(),
        rng,
        1,
    )
    .unwrap();
    Device {
        id: certificate.device,
        signed: Signed::sign(key, &certificate),
        identity,
    }
}

fn world(seed: u8) -> World {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let account = AccountId::random(&mut rng);
    let account_key = SigningKey::generate(&mut rng);
    let laptop = device(&mut rng, account, &account_key, "laptop");
    let phone = device(&mut rng, account, &account_key, "phone");
    let tablet = device(&mut rng, account, &account_key, "tablet");
    World {
        rng,
        account,
        account_key,
        laptop,
        phone,
        tablet,
    }
}

impl World {
    /// Version 2: trusts laptop and tablet, revokes `revoked`.
    fn list(&self, revoked: &[DeviceId]) -> DeviceList {
        DeviceList {
            format: DEVICE_FORMAT,
            account: self.account,
            version: 2,
            devices: [&self.laptop, &self.tablet]
                .iter()
                .map(|device| DeviceEntry {
                    device: device.id,
                    certificate: CertificateHash(device.signed.hash()),
                })
                .collect(),
            revoked: revoked.to_vec(),
        }
    }

    /// The laptop wipes the phone.
    fn order(&mut self, erase_files: bool) -> WipeAnswer {
        let list = self.list(&[self.phone.id]);
        let wipe = DeviceWipe::new(
            &list,
            self.phone.id,
            self.laptop.id,
            erase_files,
            &mut self.rng,
            9,
        )
        .unwrap();
        WipeAnswer::Wipe(Box::new(WipeOrder {
            wipe: Signed::sign(self.laptop.identity.signing_key(), &wipe),
            issuer: self.laptop.signed.clone(),
            list: Signed::sign(&self.account_key, &list),
        }))
    }

    fn apply(
        &self,
        answer: &WipeAnswer,
        me: DeviceId,
        wiper: &FakeWiper,
    ) -> Result<WipeOutcome, WipeError> {
        block_on(apply_wipe(
            answer,
            me,
            self.account,
            &self.account_key.verifying_key(),
            wiper,
        ))
    }
}

const ALL: [&str; 6] = ["begin", "keys", "index", "cache", "files", "finish"];
const KEEP_FILES: [&str; 5] = ["begin", "keys", "index", "cache", "finish"];

#[test]
fn a_verified_wipe_erases_keys_first_then_everything() {
    let mut w = world(1);
    let wiper = FakeWiper::default();
    let answer = w.order(true);
    let outcome = w.apply(&answer, w.phone.id, &wiper).unwrap();
    assert_eq!(outcome, WipeOutcome::Wiped(WipeScope { erase_files: true }));
    assert_eq!(wiper.steps(), ALL);
    assert_eq!(block_on(wiper.pending()).unwrap(), None);
}

#[test]
fn files_stay_on_desktop_unless_asked_and_always_go_in_a_sandbox() {
    let mut w = world(2);
    let answer = w.order(false);
    let desktop = FakeWiper::default();
    let outcome = w.apply(&answer, w.phone.id, &desktop).unwrap();
    assert_eq!(
        outcome,
        WipeOutcome::Wiped(WipeScope { erase_files: false })
    );
    assert_eq!(desktop.steps(), KEEP_FILES);

    let mobile = FakeWiper {
        sandbox: true,
        ..FakeWiper::default()
    };
    let outcome = w.apply(&answer, w.phone.id, &mobile).unwrap();
    assert_eq!(outcome, WipeOutcome::Wiped(WipeScope { erase_files: true }));
    assert_eq!(mobile.steps(), ALL);
}

#[test]
fn a_wipe_for_another_device_erases_nothing() {
    let mut w = world(3);
    let answer = w.order(true);
    for me in [w.tablet.id, w.laptop.id] {
        let wiper = FakeWiper::default();
        assert_eq!(
            w.apply(&answer, me, &wiper),
            Err(WipeError::NotForThisDevice)
        );
        assert_no_steps(&wiper);
    }
}

#[test]
fn forged_wipes_erase_nothing() {
    let mut w = world(4);
    let WipeAnswer::Wipe(good) = w.order(true) else {
        unreachable!()
    };
    let list = w.list(&[w.phone.id]);
    let wipe = good
        .wipe
        .verify(&w.laptop.identity.verifying_key())
        .unwrap();
    let server_key = SigningKey::generate(&mut w.rng);
    let forged = [
        // Signed by a key the server made up.
        WipeOrder {
            wipe: Signed::sign(&server_key, &wipe),
            ..(*good).clone()
        },
        // Signed by the target itself.
        WipeOrder {
            wipe: Signed::sign(w.phone.identity.signing_key(), &wipe),
            ..(*good).clone()
        },
        // A list the account never signed.
        WipeOrder {
            list: Signed::sign(&server_key, &list),
            ..(*good).clone()
        },
        // Another device's certificate as the issuer.
        WipeOrder {
            issuer: w.tablet.signed.clone(),
            ..(*good).clone()
        },
    ];
    for order in forged {
        let wiper = FakeWiper::default();
        let answer = WipeAnswer::Wipe(Box::new(order));
        assert!(matches!(
            w.apply(&answer, w.phone.id, &wiper),
            Err(WipeError::Rejected(_))
        ));
        assert_no_steps(&wiper);
    }
    // Another account's key pinned on the device.
    let wiper = FakeWiper::default();
    let other = SigningKey::generate(&mut w.rng);
    let answer = WipeAnswer::Wipe(good.clone());
    let result = block_on(apply_wipe(
        &answer,
        w.phone.id,
        w.account,
        &other.verifying_key(),
        &wiper,
    ));
    assert!(matches!(result, Err(WipeError::Rejected(_))));
    // Another account ID.
    let result = block_on(apply_wipe(
        &answer,
        w.phone.id,
        AccountId::random(&mut w.rng),
        &w.account_key.verifying_key(),
        &wiper,
    ));
    assert!(matches!(result, Err(WipeError::Rejected(_))));
    assert_no_steps(&wiper);
}

#[test]
fn a_verified_revoking_list_stops_sync_and_erases_nothing() {
    let w = world(5);
    let list = w.list(&[w.phone.id]);
    let answer = WipeAnswer::Revoked(Box::new(Signed::sign(&w.account_key, &list)));
    let wiper = FakeWiper::default();
    assert_eq!(
        w.apply(&answer, w.phone.id, &wiper),
        Ok(WipeOutcome::Removed { list_version: 2 })
    );
    assert_no_steps(&wiper);
}

#[test]
fn an_unverified_or_foreign_revoking_list_changes_nothing() {
    let mut w = world(6);
    let server_key = SigningKey::generate(&mut w.rng);
    let revoking = w.list(&[w.phone.id]);
    let wiper = FakeWiper::default();

    // Not signed by the account.
    let answer = WipeAnswer::Revoked(Box::new(Signed::sign(&server_key, &revoking)));
    assert!(matches!(
        w.apply(&answer, w.phone.id, &wiper),
        Err(WipeError::Rejected(_))
    ));
    // Signed, but does not revoke this device.
    let answer = WipeAnswer::Revoked(Box::new(Signed::sign(&w.account_key, &w.list(&[]))));
    assert_eq!(
        w.apply(&answer, w.phone.id, &wiper),
        Err(WipeError::NotForThisDevice)
    );
    // Signed, revokes this device ID, but for another account.
    let foreign = DeviceList {
        account: AccountId::random(&mut w.rng),
        ..revoking.clone()
    };
    let answer = WipeAnswer::Revoked(Box::new(Signed::sign(&w.account_key, &foreign)));
    assert_eq!(
        w.apply(&answer, w.phone.id, &wiper),
        Err(WipeError::NotForThisDevice)
    );
    // Unknown list format.
    let future = DeviceList {
        format: DEVICE_FORMAT + 1,
        ..revoking
    };
    let answer = WipeAnswer::Revoked(Box::new(Signed::sign(&w.account_key, &future)));
    assert_eq!(
        w.apply(&answer, w.phone.id, &wiper),
        Err(WipeError::Rejected(ProtoError::UnsupportedFormat(
            DEVICE_FORMAT + 1
        )))
    );
    assert_no_steps(&wiper);
}

#[test]
fn an_interrupted_wipe_resumes_without_asking_again() {
    for failing in ["keys", "index", "cache", "files", "finish"] {
        let mut w = world(7);
        let wiper = FakeWiper::default();
        *wiper.fail.lock().unwrap() = Some(failing);
        let answer = w.order(true);
        assert_eq!(
            w.apply(&answer, w.phone.id, &wiper),
            Err(WipeError::Step(format!("{failing} failed")))
        );
        assert_eq!(
            block_on(wiper.pending()).unwrap(),
            Some(WipeScope { erase_files: true }),
            "{failing}: the decision stays recorded"
        );
        assert_eq!(
            block_on(resume_wipe(&wiper)),
            Ok(Some(WipeScope { erase_files: true }))
        );
        assert_eq!(block_on(wiper.pending()).unwrap(), None);
        // Every step ran (again) after the failure, keys first.
        let steps = wiper.steps();
        let resumed = &steps[steps.len() - 5..];
        assert_eq!(resumed, ["keys", "index", "cache", "files", "finish"]);
    }
}

#[test]
fn a_failed_begin_erases_nothing_and_leaves_nothing_to_resume() {
    let mut w = world(8);
    let wiper = FakeWiper::default();
    *wiper.fail.lock().unwrap() = Some("begin");
    let answer = w.order(true);
    assert_eq!(
        w.apply(&answer, w.phone.id, &wiper),
        Err(WipeError::Step("begin failed".into()))
    );
    assert_no_steps(&wiper);
    assert_eq!(block_on(resume_wipe(&wiper)), Ok(None));
    assert_no_steps(&wiper);
}

#[test]
fn resume_keeps_the_recorded_scope() {
    let wiper = FakeWiper::default();
    *wiper.pending.lock().unwrap() = Some(WipeScope { erase_files: false });
    assert_eq!(
        block_on(resume_wipe(&wiper)),
        Ok(Some(WipeScope { erase_files: false }))
    );
    assert_eq!(wiper.steps(), ["keys", "index", "cache", "finish"]);
}

fn assert_no_steps(wiper: &FakeWiper) {
    assert_eq!(wiper.steps(), Vec::<&str>::new(), "nothing may be erased");
}
