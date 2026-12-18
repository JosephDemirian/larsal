//! Custody and the read chain (FIL-06.4, FIL-06.5): capture ciphertext through one
//! verified handle into private scratch, seal it, prove all of it, and only then give
//! plaintext from the same handle. A state's only way in is the state before it.

use crate::Control;
use crate::Phase;
use crate::content::{self, Gate, HEADER, Plan};
use crate::custody::{self, Known, Step};
use crate::error::{Error, io};
use crate::keys::MasterKeys;
use crate::names::hex;
use crate::recovery::Kept;
use crate::store::{self, Fwd, Undo};
use crate::vault::{Digest, Kind, Node, Vault};
use larsal_crypto::hash::{Algorithm, Hasher};
use larsal_crypto::random;
use larsal_platform::macos::{NodeInfo, free_bytes, info_of, open_dir_in, open_regular_in};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;

const COPY_BLOCK: usize = 1 << 20;
/// A capture's one ciphertext copy in its own scratch folder.
const SCRATCH_FILE: &str = "ciphertext";

/// What was seen of the source: nothing changed under the copy if all of it still holds.
fn same_source(a: &NodeInfo, b: &NodeInfo) -> bool {
    a == b
}

/// Opens one stored object: a regular file with one name, never a link or a FIFO, never
/// waiting. A second name is refused: a hard link is another way to change it.
pub(crate) fn open_object(dir: &File, name: &OsStr) -> Result<(File, NodeInfo), Error> {
    let file = open_regular_in(dir, name).map_err(|e| match e.kind() {
        std::io::ErrorKind::InvalidInput => Error::Open,
        _ => io(&e),
    })?;
    let info = info_of(&file).map_err(|e| io(&e))?;
    if info.nlink != 1 {
        return Err(Error::Open);
    }
    Ok((file, info))
}

/// What a verified copy of an object is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Copied {
    pub(crate) digest: Digest,
    pub(crate) len: u64,
    pub(crate) source: NodeInfo,
}

/// Copies one object through one handle into `dest`, with its digest, and proves the
/// source did not change: size, identity and times before and after, and the bytes
/// counted. Any difference, or any I/O failure, aborts.
pub(crate) fn copy_verified(
    dir: &File,
    name: &OsStr,
    dest: &mut File,
    gate: &mut Gate<'_>,
) -> Result<Copied, Error> {
    let (mut src, before) = open_object(dir, name)?;
    crate::seam::hit("capture.after_open")?;
    // FIL-06.4, FIL-06.13 (RT-5): a copy that cannot fit is refused before its first byte,
    // as a write's preflight is; a sparse object can claim terabytes.
    if before.size > free_bytes(dest).map_err(|e| io(&e))? {
        return Err(Error::Space);
    }
    let fwd = gate.fwd();
    let mut hasher = Hasher::new(Algorithm::Sha256);
    let mut block = vec![0u8; COPY_BLOCK];
    let mut copied = 0u64;
    loop {
        let got = match fwd.read_into(&mut src, &mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(&e)),
        };
        if got == 0 {
            break;
        }
        let part = block.get(..got).ok_or(Error::Io)?;
        crate::seam::hit("capture.write")?;
        fwd.write(dest, part).map_err(|e| io(&e))?;
        hasher.update(part);
        let n = u64::try_from(got).map_err(|_| Error::Io)?;
        copied = copied.checked_add(n).ok_or(Error::Io)?;
        if copied > before.size {
            return Err(Error::Io);
        }
        gate.pass(n)?;
    }
    crate::seam::hit("capture.before_recheck")?;
    let after = info_of(&src).map_err(|e| io(&e))?;
    if copied != before.size || !same_source(&before, &after) {
        return Err(Error::Io);
    }
    // No flush here (E23-S6): a capture's scratch copy loses its name at once and is read
    // back through its own handle (FIL-06.6), so a device flush (about 5 ms) bought nothing
    // for each read; keep_base syncs the base copy it keeps (FIL-06.13).
    let digest = Digest::from_hash(hasher.finalize().expose())?;
    Ok(Copied {
        digest,
        len: copied,
        source: before,
    })
}

/// Ciphertext in custody: one read handle on a file with no name and no writer. It has
/// not been proven.
#[derive(Debug)]
pub struct Snapshot<'v> {
    vault: &'v Vault,
    file: File,
    digest: Digest,
    len: u64,
}

/// Ciphertext whose every chunk has been proven. Only this hands out plaintext. Holds no
/// key: it opens the header again from the session's keys, so a lock leaves it unable to
/// release anything.
#[derive(Debug)]
pub struct Validated<'v> {
    vault: &'v Vault,
    file: File,
    digest: Digest,
    plan: Plan,
}

/// Reads a whole file's header from custody.
fn header_of(fwd: Fwd<'_>, file: &File) -> Result<[u8; HEADER], Error> {
    let mut header = [0u8; HEADER];
    fwd.read_exact(file, &mut header, 0)
        .map_err(|e| store::or(&e, Error::Open))?;
    Ok(header)
}

/// One pass over sealed ciphertext: the header proven, every chunk proven, each given
/// to `sink` in order.
fn pass(
    vault: &Vault,
    keys: &MasterKeys,
    file: &File,
    plan: Plan,
    gate: &mut Gate<'_>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let fwd = gate.fwd();
    let (key, nonce) = content::open_header(keys, &header_of(fwd, file)?)?;
    content::open_chunks(
        &key,
        &nonce,
        plan,
        vault.workers_for(plan.chunks),
        &mut |at, room| {
            fwd.read_exact(file, room, at)
                .map_err(|e| store::or(&e, Error::Open))
        },
        gate,
        sink,
    )
}

impl<'v> Snapshot<'v> {
    /// The SHA-256 of the captured ciphertext: the version an update names as its base.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// Proves the whole file with the plaintext thrown away.
    ///
    /// # Errors
    /// [`Error::Open`] for any changed byte, illegal fragment, reorder, repeat or splice,
    /// with no plaintext given anywhere; [`Error::Locked`], [`Error::Cancelled`].
    pub fn validate(self, control: Control<'_>) -> Result<Validated<'v>, Error> {
        let turn = self.vault.exclusive()?;
        let keys = turn.keys()?;
        let plan = content::plan(self.len)?;
        let mut gate = self.vault.gate(control, Phase::Validate);
        pass(self.vault, keys, &self.file, plan, &mut gate, &mut |_| {
            Ok(())
        })?;
        Ok(Validated {
            vault: self.vault,
            file: self.file,
            digest: self.digest,
            plan,
        })
    }
}

impl Validated<'_> {
    /// The SHA-256 of the proven ciphertext.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// The plaintext size.
    #[must_use]
    pub fn plain_len(&self) -> u64 {
        self.plan.plain
    }

    /// Gives the plaintext to `out`, from the same handle, checking every tag again.
    ///
    /// # Errors
    /// [`Error::Locked`] once the session is locked; [`Error::Open`] if custody failed,
    /// [`Error::Io`] if `out` did, [`Error::Cancelled`].
    pub fn write_to(self, out: &mut dyn Write, control: Control<'_>) -> Result<u64, Error> {
        let turn = self.vault.exclusive()?;
        self.give(turn.keys()?, out, control)?;
        Ok(self.plan.plain)
    }

    /// Gives the plaintext to the new file `out` and makes it durable, both under this
    /// call's turn (C1R8-09). The sync is the copy's commit, a store call: a lock before
    /// its ask stops it, and once asked it is the call in hand, and its end is the call's.
    ///
    /// # Errors
    /// As [`Validated::write_to`], with [`Error::Io`] when the sync fails.
    pub fn save_to(self, out: &mut File, control: Control<'_>) -> Result<u64, Error> {
        let turn = self.vault.exclusive()?;
        self.give(turn.keys()?, out, control)?;
        self.vault.fwd().sync(out).map_err(|e| io(&e))?;
        Ok(self.plan.plain)
    }

    /// The release: every chunk checked again and given to `out` in order, each only once
    /// the lock is asked for it (C1R8-02).
    fn give(
        &self,
        keys: &MasterKeys,
        out: &mut dyn Write,
        control: Control<'_>,
    ) -> Result<(), Error> {
        let mut gate = self.vault.gate(control, Phase::Write);
        pass(
            self.vault,
            keys,
            &self.file,
            self.plan,
            &mut gate,
            &mut |plain| out.write_all(plain).map_err(|e| io(&e)),
        )
    }
}

/// The most bytes one [`Vault::read_range`] gives: one view page (FIL-05.7).
pub const MAX_RANGE: usize = 1 << 20;

/// A proven file kept for a first-party view (FIL-05.7, FIL-06.15): its sealed
/// ciphertext handle and its shape, bound to the session that proved it. It holds no key
/// and no plaintext: only [`Vault::read_range`] of that session gives bytes from it, so a
/// lock leaves it unable to release anything. Dropping it closes the handle, and the
/// nameless ciphertext copy goes with it.
#[derive(Debug)]
pub struct Opened {
    generation: u64,
    file: File,
    digest: Digest,
    plan: Plan,
}

impl Validated<'_> {
    /// Keeps this proven file for a view (FIL-05.7).
    #[must_use]
    pub fn keep_open(self) -> Opened {
        Opened {
            generation: self.vault.generation(),
            file: self.file,
            digest: self.digest,
            plan: self.plan,
        }
    }
}

impl Opened {
    /// The plaintext size.
    #[must_use]
    pub fn plain_len(&self) -> u64 {
        self.plan.plain
    }

    /// The SHA-256 of the proven ciphertext: the version an edit names as its base.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.digest
    }
}

impl Vault {
    /// Up to `len` bytes of an opened file's plaintext from `offset` (FIL-05.7): at most
    /// [`MAX_RANGE`], fewer at the end, none past it. Only the chunks that hold them are
    /// opened, each tag checked again, into a wiping buffer.
    ///
    /// # Errors
    /// [`Error::Locked`] once this session is locked, or for a file another session
    /// opened; [`Error::Open`] if custody failed.
    pub fn read_range(
        &self,
        opened: &Opened,
        offset: u64,
        len: usize,
    ) -> Result<larsal_crypto::secret::SecretBytes, Error> {
        if opened.generation != self.generation() {
            return Err(Error::Locked);
        }
        let turn = self.reading()?;
        let keys = turn.keys()?;
        let fwd = self.fwd();
        let (key, nonce) = content::open_header(keys, &header_of(fwd, &opened.file)?)?;
        content::open_range(
            &key,
            &nonce,
            opened.plan,
            &mut |at, room| {
                fwd.read_exact(&opened.file, room, at)
                    .map_err(|e| store::or(&e, Error::Open))
            },
            offset,
            len.min(MAX_RANGE),
        )
    }

    /// Captures a file's ciphertext into private scratch and seals it (FIL-06.4). A link's
    /// target is stored the same way, and comes back as bytes: it is never followed.
    ///
    /// # Errors
    /// [`Error::Open`] for a node that is no file or a hostile object; [`Error::Io`] when
    /// the source changed or could not be read, with nothing kept; [`Error::Locked`],
    /// [`Error::Busy`], [`Error::Cancelled`].
    pub fn capture(&self, node: &Node, control: Control<'_>) -> Result<Snapshot<'_>, Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.check_node(node)?;
        if !matches!(node.kind(), Kind::File | Kind::Link) {
            return Err(Error::Open);
        }
        let (dir, name) = self.place(keys, node)?;
        let mut gate = self.gate(control, Phase::Capture);
        let (file, copied) = self.scratch_copy(&dir, &name, &mut gate)?;
        // FIL-06.9 (RT-1): a version this Mac's own committed update replaced at this name
        // stops here, unrepaired; both copies are in that update's record.
        if self.known_older(node, copied.digest) {
            return Err(Error::Changed);
        }
        Ok(Snapshot {
            vault: self,
            file,
            digest: copied.digest,
            len: copied.len,
        })
    }

    /// FIL-06.9: whether `digest` at `node`'s name is a version this Mac's own committed
    /// update replaced there, its record still kept.
    fn known_older(&self, node: &Node, digest: Digest) -> bool {
        let Some(stored) = node.stored.as_ref() else {
            return false;
        };
        let key = (node.parent.clone(), stored.entry().to_owned(), digest);
        self.known_older
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key)
    }

    /// Captures one copy of a recovery record: ciphertext in custody like any other, so
    /// its plaintext comes only through the same chain.
    ///
    /// # Errors
    /// [`Error::Input`] for an unknown or unproven record or copy, others as
    /// [`Vault::capture`].
    pub fn capture_recovery(
        &self,
        id: &str,
        which: Kept,
        control: Control<'_>,
    ) -> Result<Snapshot<'_>, Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        let record = self.open_record(keys, id)?;
        let mut gate = self.gate(control, Phase::Capture);
        let (file, copied) = self.scratch_copy(&record.dir, OsStr::new(which.file()), &mut gate)?;
        let wanted = match which {
            Kept::Base => record.journal.base,
            Kept::New => record.journal.new,
        };
        if wanted != Some(copied.digest) {
            return Err(Error::Input);
        }
        Ok(Snapshot {
            vault: self,
            file,
            digest: copied.digest,
            len: copied.len,
        })
    }

    /// A verified copy into fresh private scratch, sealed: every writable handle closed,
    /// the writable name gone, one read handle kept.
    fn scratch_copy(
        &self,
        dir: &File,
        name: &OsStr,
        gate: &mut Gate<'_>,
    ) -> Result<(File, Copied), Error> {
        let mut id = [0u8; 16];
        random::fill(&mut id).map_err(|_| Error::Io)?;
        let op = format!("op-{}", hex(&id));
        let op = OsStr::new(&op);
        let fwd = self.fwd();
        fwd.mkdir(self.scratch(), op, 0o700).map_err(|e| io(&e))?;
        let place = open_dir_in(self.scratch(), op).map_err(|e| io(&e))?;
        let place_id = info_of(&place)
            .map(|i| (i.dev, i.ino))
            .map_err(|e| io(&e))?;
        let file_name = OsStr::new(SCRATCH_FILE);
        let mut made = None;
        let done = (|| {
            // RT-6: held while this copy lives, so a later session's sweep leaves it.
            place.try_lock().map_err(|_| Error::Io)?;
            let mut writer = fwd.create(&place, file_name, 0o600).map_err(|e| io(&e))?;
            made = Some(
                info_of(&writer)
                    .map(|i| (i.dev, i.ino))
                    .map_err(|e| io(&e))?,
            );
            let copied = copy_verified(dir, name, &mut writer, gate)?;
            let reader = open_regular_in(&place, file_name).map_err(|e| io(&e))?;
            drop(writer);
            Ok::<_, Error>((reader, copied))
        })();
        // Whatever happened, the name goes: scratch is ours, and holds only ciphertext.
        // Cleanup (b) of C1R7-01: asked nothing, also after a lock; each by the identity
        // this call recorded (R1). A cleanup that fails is the answer: Uncertain.
        let unlinked = match made {
            Some(id) => custody::step(Undo, &place, file_name, Known::node(id), Step::Remove),
            None => Ok(()),
        };
        let cleaned = unlinked.and_then(|()| {
            custody::step(
                Undo,
                self.scratch(),
                op,
                Known::folder(place_id, &[]),
                Step::Rmdir,
            )
        });
        let (reader, copied) = match (done, cleaned) {
            (Ok(done), Ok(())) => done,
            (Err(e), Ok(())) => return Err(e),
            (_, Err(_)) => return Err(Error::Uncertain),
        };
        if info_of(&reader).map_err(|e| io(&e))?.nlink != 0 {
            return Err(Error::Io);
        }
        Ok((reader, copied))
    }

    /// RT-6 (FIL-06.4, FIL-06.14): what a killed session's capture left in scratch goes at
    /// the next unlock: an `op-` folder of this crate's own form whose lock no live copy
    /// holds, with its one ciphertext copy, each by the identity read on it right before
    /// (custody::step). Anything else stays; a step that fails is said by the next tidy.
    pub(crate) fn sweep_scratch(&self) {
        let file = OsStr::new(SCRATCH_FILE);
        let Ok(names) = Fwd::setup().names(self.scratch(), crate::limits::MAX_CHILDREN) else {
            return;
        };
        for name in names {
            let ours = name
                .to_str()
                .and_then(|n| n.strip_prefix("op-"))
                .is_some_and(|h| {
                    h.len() == 32 && h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
                });
            let Some(place) = ours
                .then(|| open_dir_in(self.scratch(), &name).ok())
                .flatten()
            else {
                continue;
            };
            // One with no copy in it may be a capture's at its first step or its last, so
            // it is not even tried (C1-03, C2-05): a try holds the lock for a moment, and
            // the capture's own try in that moment would fail. A kill there leaves one empty
            // folder for good.
            let copy = || custody::id_at(&place, file);
            // A live copy holds it; one that a killed process held is free.
            if copy().is_none() || place.try_lock().is_err() {
                continue;
            }
            // Looked at again under the lock: a capture that ended since then took it.
            let (Some(id), Ok(info)) = (copy(), info_of(&place)) else {
                continue;
            };
            let gone = custody::step(Undo, &place, file, Known::node(id), Step::Remove);
            let gone = gone.and_then(|()| {
                custody::step(
                    Undo,
                    self.scratch(),
                    &name,
                    Known::folder((info.dev, info.ino), &[]),
                    Step::Rmdir,
                )
            });
            if gone.is_err() {
                self.unproven
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    /// Reads a whole file to `out`: capture, prove, then release.
    ///
    /// # Errors
    /// As the three states.
    pub fn read_to(
        &self,
        node: &Node,
        out: &mut dyn Write,
        control: Control<'_>,
    ) -> Result<u64, Error> {
        let snapshot = self.capture(node, &mut *control)?;
        snapshot.validate(&mut *control)?.write_to(out, control)
    }
}
