//! oxidrive sync engine: sans-I/O state machines, conflict rules and the traits for all
//! outside dependencies.
//!
//! The heart is [`reconcile`]: a pure function comparing what this device last synced (the
//! base), what is on disk now (local) and what the collection holds (remote), and returning a
//! [`Plan`]. Every sync decision, including conflict handling, lives there, so it can be
//! tested exhaustively. An executor (next step) carries plans out.

mod attest;
mod collections;
mod devices;
mod engine;
mod error;
mod inbox;
mod keyring;
mod model;
mod names;
mod node_rotation;
mod pairing;
mod path;
mod plan;
mod reconcile;
mod remote;
mod rotation;
mod scan;
mod signup;
mod traits;
mod wipe;

pub use attest::{
    Alarm, AttestInput, AttestReport, BackfillError, backfill_chain, check_attestations,
};
pub use collections::{
    CollectionError, NewCollection, OpenedCollection, create_collection, open_collection,
};
pub use devices::{DeviceListError, DevicesInput, VerifiedDevices, verify_devices};
pub use engine::{
    ATTEST_EVERY_MS, AccountTrust, ClaimReport, ConflictTag, DevicesReport, Engine, EngineConfig,
    HeadsReport, IgnoreRule, InboxAuthority, SyncReport, UploadCheck,
};
pub use error::EngineError;
pub use inbox::{Claim, InboxUploader, Photo, Uploaded, check_item, claim_item, item_node};
pub use keyring::{DeviceKeys, KeysError, open_device_keys};
pub use model::{
    Base, BaseEntry, BaseKind, LocalEntry, LocalTree, RemoteKind, RemoteNode, RemoteTree, Stat,
    TreeError, remote_paths,
};
pub use names::{conflict_name, windows_allows};
pub use node_rotation::{RotatedNode, node_rotation_pending, rotate_node_keys};
pub use pairing::{
    ApproveInput, Approved, Joined, PairingError, accept_approval, approve, pairing_code,
    pairing_request,
};
pub use path::RelPath;
pub use plan::{Conflict, Pause, Plan, SkipReason, Skipped, Step};
pub use reconcile::{FsRules, MassDeleteBrake, Options, reconcile};
pub use remote::{CollectionKeys, FileMeta, RemoteEntry, RemoteState};
pub use rotation::{RotatedKeys, RotationError, RotationInput, rotate_keys};
pub use scan::{ENGINE_DIR, MARKER, Scan, content_hash, is_engine_path, marker_path, scan};
pub use signup::{FIRST_EPOCH, NewAccount, SignupError, SignupInput, new_account};
pub use traits::{
    Attested, Clock, DevicesApi, DirEntry, DirList, FileSystem, FsEntry, FsError, HeadAttestApi,
    InboxClaimApi, InboxUploadApi, IndexError, IndexState, IndexStore, IndexTxn, ServerApi,
    ServerError, TempId,
};
pub use wipe::{WipeError, WipeOutcome, WipeScope, Wiper, apply_wipe, resume_wipe};
