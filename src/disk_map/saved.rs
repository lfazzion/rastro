//! Disk maps saved in `dados\mapas`, so the next question about the same place is answered from
//! the file in a fraction of a second instead of reading the disk again (7 s for a whole drive).
//!
//! A map is the tree exactly as it is in memory, compressed: an uncompressed header with the place
//! and the date, so choosing a map does not open the others, then the four arrays of the tree.
//! Every number is checked when reading, so a damaged file is skipped, never trusted.

use super::{DiskNode, DiskTree, NO_PARENT, NodeId};
use crate::audit;
use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, SystemTime},
};

const MAGIC: &[u8; 12] = b"RASTRO-MAPA\n";
/// 2: dates of the files. A map of another version is not read, and the next save clears it.
const VERSION: u32 = 2;
const EXTENSION: &str = "mapa";
/// Maps of folders kept, besides one per drive; the oldest go first. A drive with 800 thousand
/// items takes about 14 MB.
const KEEP_FOLDERS: usize = 12;
/// Older maps are deleted: they no longer describe the disk.
const MAX_KEPT_AGE: u64 = 30 * 86_400;
/// A map read less than this long ago is used as it is; an older one is shown while the disk is
/// read again.
pub const FRESH: u64 = 30 * 60;
const NODE_BYTES: usize = 32;
/// Larger than any real drive needs; protects against a damaged count.
const MAX_TREE_BYTES: u64 = 4 << 30;
const MAX_ROOT_BYTES: u32 = 32 * 1024;

pub fn folder(dados: &Path) -> PathBuf {
    dados.join("mapas")
}

/// Place and date of a saved map, read without opening the tree.
#[derive(Clone, Debug)]
pub struct Saved {
    pub file: PathBuf,
    pub root: PathBuf,
    pub scanned_at: u64,
}

/// Saves `tree` and keeps only the newest maps.
pub fn save(tree: &DiskTree, dados: &Path) -> io::Result<PathBuf> {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let dir = folder(dados);
    fs::create_dir_all(&dir)?;
    let stem = file_stem(&tree.root_path);
    let file = dir.join(format!("{stem}.{EXTENSION}"));
    // A name of its own, so the window and a command saving at once never write the same file.
    let write = WRITES.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{stem}.{}-{write}.tmp", std::process::id()));
    let written = File::create(&tmp).and_then(|f| tree.write_to(BufWriter::new(f)));
    if let Err(error) = written.and_then(|()| fs::rename(&tmp, &file)) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    prune(&dir);
    Ok(file)
}

enum Job {
    Save(Arc<DiskTree>),
    Forget(Vec<(PathBuf, bool)>),
    /// Answers once every job before it is done.
    Flush(mpsc::Sender<()>),
}

/// Writes maps on a thread of its own, at background priority, one job at a time and in order:
/// of several versions of the same map waiting, only the newest is written.
pub struct Saver {
    tx: mpsc::Sender<Job>,
}

impl Saver {
    pub fn new(dados: PathBuf) -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::spawn(move || {
            audit::use_background_priority();
            while let Ok(first) = rx.recv() {
                let mut jobs: Vec<Job> = Vec::new();
                for job in std::iter::once(first).chain(rx.try_iter()) {
                    // A newer version replaces an earlier waiting save for the same root,
                    // as long as no removal or flush was queued in between.
                    if let Job::Save(tree) = &job {
                        let mut coalesced = false;
                        for waiting_job in jobs.iter_mut().rev() {
                            match waiting_job {
                                Job::Save(waiting) if waiting.root_path == tree.root_path => {
                                    *waiting = Arc::clone(tree);
                                    coalesced = true;
                                    break;
                                }
                                Job::Save(_) => {}
                                Job::Forget(_) | Job::Flush(_) => break,
                            }
                        }
                        if coalesced {
                            continue;
                        }
                    }
                    jobs.push(job);
                }
                for job in jobs {
                    match job {
                        Job::Save(tree) => {
                            let _ = save(&tree, &dados);
                        }
                        Job::Forget(paths) => forget_removed(&dados, &paths),
                        Job::Flush(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn save(&self, tree: Arc<DiskTree>) {
        let _ = self.tx.send(Job::Save(tree));
    }

    /// `forget_removed`, after the saves already waiting.
    pub fn forget(&self, removed: Vec<(PathBuf, bool)>) {
        let _ = self.tx.send(Job::Forget(removed));
    }

    /// Waits, at most `limit`, for the jobs already waiting: when the window closes right after a
    /// removal, the maps on disk must not keep what was removed.
    pub fn flush(&self, limit: std::time::Duration) {
        let (done, wait) = mpsc::channel();
        if self.tx.send(Job::Flush(done)).is_ok() {
            let _ = wait.recv_timeout(limit);
        }
    }
}

/// The map saved for exactly `root`, if read less than `max_age` seconds ago.
pub fn find_exact(dados: &Path, root: &Path, max_age: u64) -> Option<Saved> {
    let root = audit::clean_path_str(&root.to_string_lossy());
    let oldest = audit::now().saturating_sub(max_age);
    list(&folder(dados)).into_iter().find(|s| {
        s.scanned_at >= oldest && audit::clean_path_str(&s.root.to_string_lossy()).eq_ignore_ascii_case(&root)
    })
}

/// Estimates `(nodes, names_bytes)` capacity for pre-sizing `ScanArena` from a previously saved
/// map of `root`, avoiding repeated reallocations during a rescan.
pub fn capacity_hint(dados: &Path, root: &Path) -> Option<(usize, usize)> {
    let path = folder(dados).join(format!("{}.{EXTENSION}", file_stem(root)));
    let file = File::open(path).ok()?;
    let file_bytes = file.metadata().ok()?.len();
    if file_bytes == 0 {
        return None;
    }
    let mut reader = BufReader::new(file);
    let (saved_root, _) = read_header(&mut reader).ok()?;
    let wanted = audit::clean_path_str(&root.to_string_lossy()).to_lowercase();
    let found = audit::clean_path_str(&saved_root.to_string_lossy()).to_lowercase();
    if found != wanted {
        return None;
    }
    let nodes_hint = (file_bytes / 15).clamp(1_024, 4_000_000) as usize;
    let names_hint = (file_bytes.saturating_mul(5) / 4).clamp(16_384, 128 * 1024 * 1024) as usize;
    Some((nodes_hint, names_hint))
}

/// Takes what was removed out of every saved map that has it, so the next answer does not show it.
/// Each entry pairs the removed path with whether the deletion was permanent (`true`, updating
/// `volume_used_bytes`) or moved to the Recycle Bin (`false`, preserving `volume_used_bytes`).
pub fn forget_removed(dados: &Path, removed: &[(PathBuf, bool)]) {
    if removed.is_empty() {
        return;
    }
    for found in list(&folder(dados)) {
        let root = found.root.to_string_lossy();
        if !removed.iter().any(|(p, _)| audit::inside(&p.to_string_lossy(), &root)) {
            continue;
        }
        // Retry once if a fresher scan landed on disk while we were detaching; never overwrite
        // a newer map with an older snapshot.
        for attempt in 0..2 {
            // As written, without `replay_removals`: what it would take out must reach the file.
            let Ok(mut tree) = read(&found) else {
                break;
            };
            let mut changed = false;
            for (path, permanent) in removed {
                if let Some(id) = tree.find_path(path) {
                    changed |= tree.detach_node(id, *permanent);
                }
            }
            if !changed {
                break;
            }
            if disk_scanned_at(&found.file).is_some_and(|newer| newer > tree.scanned_at) {
                if attempt == 0 {
                    continue;
                }
                break;
            }
            let _ = save(&tree, dados);
            break;
        }
    }
}

fn disk_scanned_at(file: &Path) -> Option<u64> {
    let mut reader = BufReader::new(File::open(file).ok()?);
    read_header(&mut reader).ok().map(|(_, scanned_at)| scanned_at)
}

/// The newest map, no older than `max_age` seconds, that covers `path`.
pub fn find(dados: &Path, path: &Path, max_age: u64) -> Option<Saved> {
    let path = path.to_string_lossy();
    let oldest = audit::now().saturating_sub(max_age);
    list(&folder(dados))
        .into_iter()
        .filter(|s| s.scanned_at >= oldest && audit::inside(&path, &s.root.to_string_lossy()))
        .max_by_key(|s| s.scanned_at)
}

/// Every readable map, newest first.
pub fn list(dir: &Path) -> Vec<Saved> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut maps: Vec<Saved> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION)))
        .filter_map(|file| {
            let mut reader = BufReader::new(File::open(&file).ok()?);
            let (root, scanned_at) = read_header(&mut reader).ok()?;
            Some(Saved {
                file,
                root,
                scanned_at,
            })
        })
        .collect();
    maps.sort_by_key(|s| std::cmp::Reverse(s.scanned_at));
    maps
}

/// The map, without what the removal records say left after it was read (`replay_removals`).
pub fn load(saved: &Saved) -> io::Result<DiskTree> {
    let mut tree = read(saved)?;
    // `dados\mapas\X.mapa`: the records are in `dados`.
    if let Some(dados) = saved.file.parent().and_then(Path::parent) {
        replay_removals(&mut tree, dados);
    }
    Ok(tree)
}

type SharedSlot = Arc<Mutex<(u64, Weak<DiskTree>)>>;

/// `load`, shared: jobs that open the same map at the same time wait for one decompression and
/// use the same copy, which is freed when the last of them is done. A newer save of the same
/// file is opened anew. Keeps no map alive by itself, so memory stays as low as before.
pub fn load_shared(saved: &Saved) -> io::Result<Arc<DiskTree>> {
    static OPEN: OnceLock<Mutex<HashMap<PathBuf, SharedSlot>>> = OnceLock::new();
    let slot = {
        let mut open = OPEN
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Forget maps no one uses; a slot being filled right now is kept.
        open.retain(|_, slot| slot.try_lock().map_or(true, |s| s.1.strong_count() > 0));
        Arc::clone(open.entry(saved.file.clone()).or_default())
    };
    let mut entry = slot.lock().unwrap_or_else(|e| e.into_inner());
    if entry.0 == saved.scanned_at
        && let Some(tree) = entry.1.upgrade()
    {
        return Ok(tree);
    }
    let tree = Arc::new(load(saved)?);
    *entry = (saved.scanned_at, Arc::downgrade(&tree));
    Ok(tree)
}

fn read(saved: &Saved) -> io::Result<DiskTree> {
    DiskTree::read_from(BufReader::new(File::open(&saved.file)?))
}

/// Takes out of `tree` what the removal records (`limpeza-*.json`) of the hour before it was read,
/// or later, sent away and is still gone. A map whose reading was already running when something
/// was removed, by the window or by a command, would otherwise show it again.
fn replay_removals(tree: &mut DiskTree, dados: &Path) {
    const MARGIN: u64 = 3_600;
    let since = tree.scanned_at.saturating_sub(MARGIN);
    let Ok(entries) = fs::read_dir(dados) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // `limpeza-<seconds>-...json`; the time in the name saves reading old records.
        let Some(rest) = name.strip_prefix("limpeza-").filter(|_| name.ends_with(".json")) else {
            continue;
        };
        let written = rest.split(['-', '.']).next().and_then(|t| t.parse::<u64>().ok());
        if written.is_none_or(|t| t < since) {
            continue;
        }
        let Some(log) = fs::read(entry.path()).ok().and_then(|data| {
            let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&data);
            serde_json::from_slice::<serde_json::Value>(data).ok()
        }) else {
            continue;
        };
        // Records of one item, from earlier versions, have the path at the top; older batch
        // records can also store plain path strings inside `items`.
        let items: Vec<&serde_json::Value> = match log["items"].as_array() {
            Some(items) => items.iter().collect(),
            None => vec![&log],
        };
        for item in items {
            let Some(path) = item["path"].as_str().or_else(|| item.as_str()).map(Path::new) else {
                continue;
            };
            let permanent = item["disposition"] == "permanent";
            if !path.exists()
                && let Some(id) = tree.find_path(path)
            {
                tree.detach_node(id, permanent);
            }
        }
    }
}

/// Keeps one map per drive and the newest folder maps, none older than a month. Also clears
/// files left half written by a save that was interrupted.
fn prune(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let oldest = audit::now().saturating_sub(MAX_KEPT_AGE);
    let readable = list(dir);
    let folders: Vec<&Saved> = readable.iter().filter(|s| !is_drive(&s.root)).take(KEEP_FOLDERS).collect();
    let hour_ago = SystemTime::now() - Duration::from_secs(3_600);
    for entry in entries.flatten() {
        let path = entry.path();
        let extension = path.extension().map(|e| e.to_string_lossy().to_lowercase());
        let remove = match extension.as_deref() {
            Some(EXTENSION) => !readable.iter().any(|s| {
                s.file == path && s.scanned_at >= oldest && (is_drive(&s.root) || folders.iter().any(|f| f.file == path))
            }),
            Some("tmp") => entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|modified| modified < hour_ago),
            _ => false,
        };
        if remove {
            let _ = fs::remove_file(&path);
        }
    }
}

pub fn is_drive(root: &Path) -> bool {
    let clean = audit::clean_path_str(&root.to_string_lossy());
    clean.len() == 3 && clean.ends_with(":\\")
}

/// `C` for a drive, a hash of the path for a folder.
fn file_stem(root: &Path) -> String {
    use std::hash::{Hash, Hasher};
    let clean = audit::clean_path_str(&root.to_string_lossy()).to_lowercase();
    if is_drive(root) {
        return clean[..1].to_uppercase();
    }
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    clean.hash(&mut hash);
    format!("pasta-{:016x}", hash.finish())
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("mapa salvo danificado: {what}"))
}

fn read_header(reader: &mut impl Read) -> io::Result<(PathBuf, u64)> {
    let mut magic = [0u8; 12];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC || read_u32(reader)? != VERSION {
        return Err(invalid("formato"));
    }
    let scanned_at = read_u64(reader)?;
    let len = read_u32(reader)?;
    if len == 0 || len > MAX_ROOT_BYTES {
        return Err(invalid("pasta"));
    }
    let mut root = vec![0u8; len as usize];
    reader.read_exact(&mut root)?;
    let root = String::from_utf8(root).map_err(|_| invalid("pasta"))?;
    Ok((PathBuf::from(root), scanned_at))
}

fn read_u32(reader: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64(reader: &mut impl Read) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

impl DiskTree {
    pub fn write_to(&self, mut out: impl Write) -> io::Result<()> {
        let root = self.root_path.to_string_lossy();
        out.write_all(MAGIC)?;
        out.write_all(&VERSION.to_le_bytes())?;
        out.write_all(&self.scanned_at.to_le_bytes())?;
        out.write_all(&(root.len() as u32).to_le_bytes())?;
        out.write_all(root.as_bytes())?;

        let mut body = DeflateEncoder::new(out, Compression::fast());
        let counts = [self.nodes.len(), self.children.len(), self.names.len()];
        for count in counts {
            let count = u32::try_from(count).map_err(|_| invalid("tamanho"))?;
            body.write_all(&count.to_le_bytes())?;
        }
        body.write_all(&[u8::from(self.volume_used_bytes.is_some())])?;
        for value in [
            self.volume_used_bytes.unwrap_or(0),
            self.allocated_bytes,
            self.hardlink_saved_bytes,
            self.denied_dirs as u64,
            self.cloud_only_files,
            self.cloud_only_bytes,
            self.elapsed_ms,
        ] {
            body.write_all(&value.to_le_bytes())?;
        }
        let mut chunk = Vec::with_capacity(64 * 1024);
        for nodes in self.nodes.chunks(2048) {
            chunk.clear();
            for n in nodes {
                chunk.extend_from_slice(&n.bytes.to_le_bytes());
                for field in [
                    n.parent,
                    n.name_start,
                    n.first_child,
                    n.child_count,
                    n.files,
                    n.dirs_and_flags,
                ] {
                    chunk.extend_from_slice(&field.to_le_bytes());
                }
            }
            body.write_all(&chunk)?;
        }
        for ids in self.children.chunks(16 * 1024) {
            chunk.clear();
            for id in ids {
                chunk.extend_from_slice(&id.to_le_bytes());
            }
            body.write_all(&chunk)?;
        }
        body.write_all(self.names.as_bytes())?;
        for dates in self.modified.chunks(16 * 1024) {
            chunk.clear();
            for date in dates {
                chunk.extend_from_slice(&date.to_le_bytes());
            }
            body.write_all(&chunk)?;
        }
        body.finish()?.flush()
    }

    pub fn read_from(mut input: impl Read) -> io::Result<Self> {
        let (root_path, scanned_at) = read_header(&mut input)?;
        if !root_path.is_absolute() {
            return Err(invalid("pasta"));
        }
        let mut body = DeflateDecoder::new(input).take(MAX_TREE_BYTES);
        let nodes_len = read_u32(&mut body)? as usize;
        let children_len = read_u32(&mut body)? as usize;
        let names_len = read_u32(&mut body)? as usize;
        let total = (nodes_len * (NODE_BYTES + 4) + children_len * 4 + names_len) as u64;
        if nodes_len == 0 || total > MAX_TREE_BYTES {
            return Err(invalid("tamanho"));
        }
        let mut flag = [0u8; 1];
        body.read_exact(&mut flag)?;
        let mut scalars = [0u64; 7];
        for value in &mut scalars {
            *value = read_u64(&mut body)?;
        }
        let [used, allocated_bytes, hardlink_saved_bytes, denied, cloud_files, cloud_bytes, elapsed] =
            scalars;

        // Memory grows with the data actually read, never with a count that may be damaged.
        let mut nodes = Vec::with_capacity(nodes_len.min(1 << 20));
        let mut chunk = vec![0u8; 2048 * NODE_BYTES];
        while nodes.len() < nodes_len {
            let count = (nodes_len - nodes.len()).min(2048);
            let bytes = &mut chunk[..count * NODE_BYTES];
            body.read_exact(bytes)?;
            for raw in bytes.as_chunks::<NODE_BYTES>().0 {
                let (head, fields) = raw.split_at(8);
                let mut field = fields.as_chunks::<4>().0.iter().map(|f| u32::from_le_bytes(*f));
                let mut next = || field.next().unwrap_or_default();
                nodes.push(DiskNode {
                    bytes: u64::from_le_bytes(head.try_into().unwrap_or_default()),
                    parent: next(),
                    name_start: next(),
                    first_child: next(),
                    child_count: next(),
                    files: next(),
                    dirs_and_flags: next(),
                });
            }
        }
        let mut read_exactly = |len: usize| -> io::Result<Vec<u8>> {
            let mut out = Vec::new();
            (&mut body).take(len as u64).read_to_end(&mut out)?;
            if out.len() == len { Ok(out) } else { Err(invalid("fim inesperado")) }
        };
        let numbers = |raw: Vec<u8>| -> Vec<u32> {
            raw.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
        };
        let children: Vec<NodeId> = numbers(read_exactly(children_len * 4)?);
        let names = String::from_utf8(read_exactly(names_len)?).map_err(|_| invalid("nomes"))?;
        let modified = numbers(read_exactly(nodes_len * 4)?);

        let tree = Self {
            root_path,
            nodes,
            children,
            names,
            modified,
            volume_used_bytes: (flag[0] != 0).then_some(used),
            allocated_bytes,
            hardlink_saved_bytes,
            denied_dirs: denied as usize,
            cloud_only_files: cloud_files,
            cloud_only_bytes: cloud_bytes,
            elapsed_ms: elapsed,
            scanned_at,
        };
        tree.check()?;
        Ok(tree)
    }

    /// Every index points inside the arrays and every name is whole, so no lookup can fail later.
    fn check(&self) -> io::Result<()> {
        let nodes = self.nodes.len();
        if self.nodes[0].parent != NO_PARENT {
            return Err(invalid("raiz"));
        }
        let mut name_start = 0;
        for (index, node) in self.nodes.iter().enumerate() {
            let start = node.name_start as usize;
            let first = node.first_child as usize;
            // The scan always creates a folder before what is inside it, so a parent comes
            // first: no chain of parents can loop.
            let parent_ok = node.parent == NO_PARENT || (node.parent as usize) < index;
            let kind = ((node.dirs_and_flags & super::KIND_MASK) >> super::KIND_SHIFT) as usize;
            if start < name_start
                || !self.names.is_char_boundary(start)
                || !parent_ok
                || kind >= super::FileCategory::ALL.len()
                || first.saturating_add(node.child_count as usize) > self.children.len()
            {
                return Err(invalid("nós"));
            }
            name_start = start;
        }
        // Every child is listed by its own parent, so going down cannot loop either.
        for (index, node) in self.nodes.iter().enumerate() {
            let first = node.first_child as usize;
            let listed = &self.children[first..first + node.child_count as usize];
            if listed
                .iter()
                .any(|&id| id == 0 || id as usize >= nodes || self.nodes[id as usize].parent as usize != index)
            {
                return Err(invalid("pastas"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn scanned_test_tree(name: &str) -> (PathBuf, DiskTree) {
        let root = audit::test_dir().join(format!("mapa-salvo-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("Jogos").join("Salvos")).unwrap();
        fs::write(root.join("Jogos").join("grande.bin"), vec![7u8; 50_000]).unwrap();
        fs::write(root.join("Jogos").join("Salvos").join("ação.sav"), vec![1u8; 3_000]).unwrap();
        fs::write(root.join("nota.txt"), b"oi").unwrap();
        let tree = crate::disk_map::scan_disk(
            &root,
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        (root, tree)
    }

    #[test]
    fn a_saved_map_reads_back_the_same() {
        let (root, tree) = scanned_test_tree("igual");
        let mut bytes = Vec::new();
        tree.write_to(&mut bytes).unwrap();
        let back = DiskTree::read_from(bytes.as_slice()).unwrap();
        let _ = fs::remove_dir_all(&root);

        assert_eq!(back.root_path, tree.root_path);
        assert_eq!(back.scanned_at, tree.scanned_at);
        assert_eq!(back.nodes.len(), tree.nodes.len());
        assert_eq!(back.names, tree.names);
        assert_eq!(back.children, tree.children);
        assert_eq!(back.modified, tree.modified);
        assert!(back.modified(0).is_some());
        let saves = back.find_path(&root.join("Jogos").join("Salvos").join("ação.sav")).unwrap();
        assert_eq!(back.node(saves).unwrap().bytes, tree.node(saves).unwrap().bytes);
        assert_eq!(back.node(0).unwrap().files, 3);
    }

    #[test]
    fn a_damaged_map_is_refused() {
        let (root, tree) = scanned_test_tree("danificado");
        let _ = fs::remove_dir_all(&root);
        let mut bytes = Vec::new();
        tree.write_to(&mut bytes).unwrap();
        assert!(DiskTree::read_from(&bytes[..bytes.len() / 2]).is_err());
        let mut wrong = bytes.clone();
        wrong[0] = b'X';
        assert!(DiskTree::read_from(wrong.as_slice()).is_err());

        // A node whose name starts past the end of the names.
        let mut broken = tree.clone();
        let last = broken.nodes.len() - 1;
        broken.nodes[last].name_start = broken.names.len() as u32 + 5;
        let mut bytes = Vec::new();
        broken.write_to(&mut bytes).unwrap();
        assert!(DiskTree::read_from(bytes.as_slice()).is_err());

        // A loop of parents, and a file type that does not exist: both would hang or panic later.
        for damage in [
            |t: &mut DiskTree| t.nodes[1].parent = 2,
            |t: &mut DiskTree| t.nodes[1].dirs_and_flags |= super::super::KIND_MASK,
        ] {
            let mut broken = tree.clone();
            damage(&mut broken);
            let mut bytes = Vec::new();
            broken.write_to(&mut bytes).unwrap();
            assert!(DiskTree::read_from(bytes.as_slice()).is_err());
        }
    }

    #[test]
    fn the_newest_map_that_covers_a_folder_is_found() {
        let (root, tree) = scanned_test_tree("busca");
        let dados = root.with_file_name(format!("mapa-dados-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dados);
        save(&tree, &dados).unwrap();

        let inside = root.join("Jogos");
        assert!(find(&dados, &inside, 60).is_some());
        assert!(find(&dados, &root, 60).is_some());
        assert!(find(&dados, root.parent().unwrap(), 60).is_none(), "a parent is not covered");
        let loaded = load(&find(&dados, &inside, 60).unwrap()).unwrap();
        assert!(loaded.find_path(&inside).is_some());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dados);
    }

    #[test]
    fn a_map_read_before_a_removal_does_not_show_it_again() {
        let (root, tree) = scanned_test_tree("repetida");
        let dados = root.with_file_name(format!("mapa-dados-repetida-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dados);
        save(&tree, &dados).unwrap();
        // Removed after the map was read, by something that did not update the saved map.
        let gone = root.join("Jogos").join("Salvos");
        fs::remove_dir_all(&gone).unwrap();
        crate::cleanup::record_removals(
            &dados,
            &[(gone.clone(), false, 3_000, crate::cleanup::DeleteDisposition::Recycled)],
            "teste",
        );
        let loaded = load(&find_exact(&dados, &root, 60).unwrap()).unwrap();
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dados);

        assert!(loaded.find_path(&gone).is_none());
        assert_eq!(loaded.node(0).unwrap().bytes, tree.node(0).unwrap().bytes - 3_000);
    }

    #[test]
    fn forget_removed_updates_volume_used_bytes_only_when_permanent() {
        let (root, mut tree) = scanned_test_tree("esquecer");
        tree.volume_used_bytes = Some(100_000);
        let dados = root.with_file_name(format!("mapa-dados-esquecer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dados);
        save(&tree, &dados).unwrap();

        let recycled = root.join("Jogos").join("Salvos").join("ação.sav");
        forget_removed(&dados, &[(recycled.clone(), false)]);
        let after_recycle = read(&find_exact(&dados, &root, 60).unwrap()).unwrap();
        assert!(after_recycle.find_path(&recycled).is_none());
        assert_eq!(after_recycle.node(0).unwrap().bytes, tree.node(0).unwrap().bytes - 3_000);
        assert_eq!(after_recycle.volume_used_bytes, Some(100_000));

        let permanent = root.join("Jogos").join("grande.bin");
        let saver = Saver::new(dados.clone());
        saver.forget(vec![(permanent.clone(), true)]);
        saver.flush(Duration::from_secs(5));
        let after_permanent = read(&find_exact(&dados, &root, 60).unwrap()).unwrap();
        assert!(after_permanent.find_path(&permanent).is_none());
        assert_eq!(after_permanent.node(0).unwrap().bytes, tree.node(0).unwrap().bytes - 53_000);
        assert_eq!(after_permanent.volume_used_bytes, Some(50_000));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dados);
    }

    #[test]
    fn capacity_hint_estimates_from_saved_map_and_ignores_unknown_roots() {
        let (root, tree) = scanned_test_tree("dica");
        let dados = root.with_file_name(format!("mapa-dados-dica-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dados);

        assert!(capacity_hint(&dados, &root).is_none());
        save(&tree, &dados).unwrap();

        let (nodes_hint, names_hint) = capacity_hint(&dados, &root).unwrap();
        assert!((1_024..=4_000_000).contains(&nodes_hint));
        assert!((16_384..=128 * 1024 * 1024).contains(&names_hint));
        let upper = PathBuf::from(root.to_string_lossy().to_uppercase());
        assert_eq!(capacity_hint(&dados, &upper), Some((nodes_hint, names_hint)));

        let unknown = root.with_file_name(format!("mapa-desconhecido-{}", std::process::id()));
        assert!(capacity_hint(&dados, &unknown).is_none());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&dados);
    }
}
