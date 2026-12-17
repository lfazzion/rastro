//! Full-PC disk usage scanner and squarified treemap layout engine.
//!
//! Runs without administrator privileges using parallel `FindFirstFileExW` (`FindExInfoBasic` +
//! `FIND_FIRST_EX_LARGE_FETCH`) on background-priority threads, storing the directory tree in a
//! compact `u32`-indexed arena so a drive with 1M+ files fits comfortably in memory.

use crate::{audit, cleanup, sizes};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    path::{Path, PathBuf},
    sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, GetLastError, HANDLE,
            INVALID_HANDLE_VALUE, NO_ERROR,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE, FILE_FLAGS_AND_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE, FIND_FIRST_EX_LARGE_FETCH, FindClose,
            FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
            GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
            GetVolumeInformationW, INVALID_FILE_SIZE, OPEN_EXISTING, WIN32_FIND_DATAW,
        },
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
                PropertyStandardQuery, STORAGE_PROPERTY_QUERY, StorageDeviceSeekPenaltyProperty,
                VOLUME_DISK_EXTENTS,
            },
        },
    },
    core::PCWSTR,
};

pub type NodeId = u32;
pub const NO_PARENT: NodeId = u32::MAX;

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
/// `CTL_CODE(IOCTL_VOLUME_BASE ('V' = 0x56), 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

const FLAG_IS_DIR: u32 = 1 << 30;
const FLAG_PARTIAL: u32 = 1 << 31;
const KIND_SHIFT: u32 = 27;
const KIND_MASK: u32 = 0b111 << KIND_SHIFT;
const DIRS_MASK: u32 = (1 << KIND_SHIFT) - 1;
const FILE_ATTRIBUTE_COMPRESSED_OR_SPARSE: u32 =
    FILE_ATTRIBUTE_COMPRESSED.0 | FILE_ATTRIBUTE_SPARSE_FILE.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveInfo {
    /// Root path, e.g. `"C:\\"`.
    pub root: String,
    /// Display label, e.g. `"C:"`.
    pub label: String,
    /// Friendly volume label from Windows, e.g. `"Windows"` or `"Jogos"`.
    pub volume_name: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub is_removable: bool,
}

/// Ultra-compact 32-byte node stored in a flat contiguous arena (zero per-node heap allocations).
/// Names live in `DiskTree::names` (`name_start..next.name_start`) and direct children live in
/// `DiskTree::children` (`first_child..first_child + child_count`).
#[derive(Clone, Copy, Debug)]
pub struct DiskNode {
    pub bytes: u64,
    pub parent: NodeId,
    name_start: u32,
    first_child: u32,
    child_count: u32,
    pub files: u32,
    /// Bits 0..=26 store the recursive subdirectory count, bits 27..=29 the [`FileCategory`],
    /// bit 30 = `is_dir`, bit 31 = `partial`.
    dirs_and_flags: u32,
}

impl DiskNode {
    fn new(bytes: u64, parent: NodeId, name_start: u32, is_dir: bool, kind: FileCategory) -> Self {
        Self {
            bytes,
            parent,
            name_start,
            first_child: 0,
            child_count: 0,
            files: u32::from(!is_dir),
            dirs_and_flags: if is_dir { FLAG_IS_DIR } else { 0 } | (kind as u32) << KIND_SHIFT,
        }
    }

    #[inline]
    pub fn parent(&self) -> Option<NodeId> {
        (self.parent != NO_PARENT).then_some(self.parent)
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        self.dirs_and_flags & FLAG_IS_DIR != 0
    }

    #[inline]
    pub fn partial(&self) -> bool {
        self.dirs_and_flags & FLAG_PARTIAL != 0
    }

    /// Type of a file or, for a folder, the type that takes the most space inside it.
    #[inline]
    pub fn kind(&self) -> FileCategory {
        FileCategory::ALL[((self.dirs_and_flags & KIND_MASK) >> KIND_SHIFT) as usize]
    }

    #[inline]
    fn set_kind(&mut self, kind: FileCategory) {
        self.dirs_and_flags = (self.dirs_and_flags & !KIND_MASK) | (kind as u32) << KIND_SHIFT;
    }

    #[inline]
    pub fn dirs(&self) -> u32 {
        self.dirs_and_flags & DIRS_MASK
    }

    #[inline]
    fn set_partial(&mut self, partial: bool) {
        if partial {
            self.dirs_and_flags |= FLAG_PARTIAL;
        } else {
            self.dirs_and_flags &= !FLAG_PARTIAL;
        }
    }

    #[inline]
    fn add_dirs(&mut self, delta: u32) {
        let cur = self.dirs().saturating_add(delta).min(DIRS_MASK);
        self.dirs_and_flags = (self.dirs_and_flags & !DIRS_MASK) | cur;
    }

    #[inline]
    fn sub_dirs(&mut self, delta: u32) {
        let cur = self.dirs().saturating_sub(delta);
        self.dirs_and_flags = (self.dirs_and_flags & !DIRS_MASK) | cur;
    }

    #[inline]
    fn set_dirs(&mut self, value: u32) {
        self.dirs_and_flags = (self.dirs_and_flags & !DIRS_MASK) | value.min(DIRS_MASK);
    }
}

#[derive(Clone, Debug)]
pub struct DiskScanProgress {
    pub bytes: u64,
    pub files: u64,
}

#[derive(Clone, Debug)]
pub struct DiskTree {
    pub root_path: PathBuf,
    pub nodes: Vec<DiskNode>,
    /// Flat CSR child-index array shared by all directories (1 heap allocation for the entire drive).
    children: Vec<NodeId>,
    /// Contiguous UTF-8 name buffer indexed by `DiskNode::name_start` (1 heap allocation).
    names: String,
    pub volume_used_bytes: Option<u64>,
    pub denied_dirs: usize,
    pub cloud_only_files: u64,
    pub cloud_only_bytes: u64,
    pub elapsed_ms: u64,
    /// Unix timestamp (seconds) when this scan finished.
    pub scanned_at: u64,
}

impl DiskTree {
    #[inline]
    pub fn node(&self, id: NodeId) -> Option<&DiskNode> {
        self.nodes.get(id as usize)
    }

    /// Returns the UTF-8 filename of `id` from the contiguous name arena (zero allocation).
    #[inline]
    pub fn node_name(&self, id: NodeId) -> &str {
        let idx = id as usize;
        let Some(node) = self.nodes.get(idx) else {
            return "";
        };
        let start = node.name_start as usize;
        let end = self
            .nodes
            .get(idx + 1)
            .map_or(self.names.len(), |next| next.name_start as usize);
        self.names.get(start..end).unwrap_or("")
    }

    /// Returns the direct children of `id` (sorted by `bytes` descending after scan).
    #[inline]
    pub fn children_of(&self, id: NodeId) -> &[NodeId] {
        let Some(node) = self.nodes.get(id as usize) else {
            return &[];
        };
        let start = node.first_child as usize;
        let end = start.saturating_add(node.child_count as usize);
        self.children.get(start..end).unwrap_or(&[])
    }

    /// Approximate resident heap memory of the entire tree (3 flat buffers).
    #[cfg(test)]
    pub fn memory_bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<DiskNode>()
            + self.children.capacity() * std::mem::size_of::<NodeId>()
            + self.names.capacity()
    }

    /// Reconstructs the full Windows path of `id` on demand without storing full paths per node.
    pub fn full_path(&self, id: NodeId) -> PathBuf {
        let mut segments: Vec<&str> = Vec::new();
        let mut cursor = Some(id);
        while let Some(cur) = cursor {
            let Some(node) = self.nodes.get(cur as usize) else {
                break;
            };
            let Some(parent) = node.parent() else {
                break;
            };
            segments.push(self.node_name(cur));
            cursor = Some(parent);
        }
        let mut path = self.root_path.clone();
        for seg in segments.into_iter().rev() {
            path.push(seg);
        }
        path
    }

    /// Returns the chain of ancestor nodes from root (`0`) down to `id` inclusive.
    pub fn breadcrumb(&self, id: NodeId) -> Vec<NodeId> {
        let mut chain = Vec::new();
        let mut cursor = Some(id);
        while let Some(cur) = cursor {
            chain.push(cur);
            cursor = self.nodes.get(cur as usize).and_then(DiskNode::parent);
        }
        chain.reverse();
        chain
    }

    /// True when `id` is still connected to the root (`0`) of the tree.
    pub fn is_attached(&self, mut id: NodeId) -> bool {
        let mut steps = 0;
        while id != 0 {
            steps += 1;
            if steps > self.nodes.len() {
                return false;
            }
            match self.nodes.get(id as usize).and_then(DiskNode::parent) {
                Some(p) => id = p,
                None => return false,
            }
        }
        !self.nodes.is_empty()
    }

    /// Finds the node matching `target_path` by walking down from root, case-insensitively.
    pub fn find_path(&self, target_path: &Path) -> Option<NodeId> {
        let root = audit::clean_path_str(&self.root_path.to_string_lossy());
        let target = audit::clean_path_str(&target_path.to_string_lossy());
        // Compared part by part: changing the case of a name may change its length in bytes.
        let mut parts = target.split('\\').filter(|s| !s.is_empty());
        for part in root.split('\\').filter(|s| !s.is_empty()) {
            if !same_name(part, parts.next()?) {
                return None;
            }
        }
        parts.try_fold(0, |cur, part| {
            self.children_of(cur)
                .iter()
                .copied()
                .find(|&cid| same_name(self.node_name(cid), part))
        })
    }

    /// Bytes of each file type below `id`, largest first. Reads only the tree in memory.
    pub fn bytes_by_kind(&self, id: NodeId) -> Vec<(FileCategory, u64)> {
        let mut totals = [0u64; FileCategory::ALL.len()];
        let mut stack = vec![id];
        while let Some(cur) = stack.pop() {
            let Some(node) = self.node(cur) else {
                continue;
            };
            if node.is_dir() {
                stack.extend(self.children_of(cur));
            } else {
                totals[node.kind() as usize] += node.bytes;
            }
        }
        let mut out: Vec<_> = FileCategory::ALL
            .into_iter()
            .map(|kind| (kind, totals[kind as usize]))
            .filter(|(_, bytes)| *bytes > 0)
            .collect();
        out.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
        out
    }

    /// The `limit` largest files below `folder` whose name contains `needle`, each with the position,
    /// among the children of `folder`, of the one it is in.
    pub fn largest_files(&self, folder: NodeId, limit: usize, needle: &str) -> Vec<(NodeId, usize)> {
        let mut largest: BinaryHeap<Reverse<(u64, NodeId, usize)>> = BinaryHeap::new();
        let mut stack: Vec<_> = self
            .children_of(folder)
            .iter()
            .enumerate()
            .rev()
            .map(|(group, &id)| (id, group))
            .collect();
        // Children are sorted by size, and the largest must come out of the stack first.
        while let Some((id, group)) = stack.pop() {
            let Some(node) = self.node(id) else {
                continue;
            };
            let enough = largest.len() >= limit
                && largest
                    .peek()
                    .is_some_and(|Reverse((bytes, ..))| node.bytes <= *bytes);
            // A folder smaller than the smallest chosen file cannot hold a larger one.
            if enough || node.bytes == 0 {
                continue;
            }
            if node.is_dir() {
                stack.extend(self.children_of(id).iter().rev().map(|&child| (child, group)));
            } else if contains_text(self.node_name(id), needle) {
                largest.push(Reverse((node.bytes, id, group)));
                if largest.len() > limit {
                    largest.pop();
                }
            }
        }
        largest
            .into_sorted_vec()
            .into_iter()
            .map(|Reverse((_, id, group))| (id, group))
            .collect()
    }

    /// Detaches `node_id` after it has been sent to the Recycle Bin, updating ancestor totals
    /// in place with zero heap allocations and without rescanning the volume.
    pub fn detach_node(&mut self, node_id: NodeId) -> bool {
        if node_id == 0 {
            return false;
        }
        let Some(&node) = self.nodes.get(node_id as usize) else {
            return false;
        };
        let Some(parent_id) = node.parent() else {
            return false;
        };
        let removed_bytes = node.bytes;
        let removed_files = node.files;
        let removed_dirs = node.dirs().saturating_add(u32::from(node.is_dir()));

        if let Some(&parent) = self.nodes.get(parent_id as usize) {
            let start = parent.first_child as usize;
            let count = parent.child_count as usize;
            if let Some(slice) = self.children.get_mut(start..start + count)
                && let Some(pos) = slice.iter().position(|&c| c == node_id)
            {
                slice.copy_within(pos + 1.., pos);
                self.nodes[parent_id as usize].child_count -= 1;
            }
        }
        if let Some(target) = self.nodes.get_mut(node_id as usize) {
            target.parent = NO_PARENT;
            target.bytes = 0;
            target.files = 0;
            target.set_dirs(0);
            target.first_child = 0;
            target.child_count = 0;
        }

        let mut cur = Some(parent_id);
        while let Some(anc) = cur {
            let next = if let Some(n) = self.nodes.get_mut(anc as usize) {
                n.bytes = n.bytes.saturating_sub(removed_bytes);
                n.files = n.files.saturating_sub(removed_files);
                n.sub_dirs(removed_dirs);
                n.parent()
            } else {
                None
            };
            self.sort_children(anc);
            cur = next;
        }
        if let Some(used) = &mut self.volume_used_bytes {
            *used = used.saturating_sub(removed_bytes);
        }
        true
    }

    fn sort_children(&mut self, parent: NodeId) {
        let node = self.nodes[parent as usize];
        let start = node.first_child as usize;
        let end = start + node.child_count as usize;
        if end <= start + 1 || end > self.children.len() {
            return;
        }
        let nodes = &self.nodes;
        let names = &self.names;
        let name_of = |id: NodeId| -> &str {
            let idx = id as usize;
            let s = nodes[idx].name_start as usize;
            let e = nodes.get(idx + 1).map_or(names.len(), |n| n.name_start as usize);
            &names[s..e]
        };
        self.children[start..end].sort_unstable_by(|&a, &b| {
            let na = nodes[a as usize];
            let nb = nodes[b as usize];
            nb.bytes
                .cmp(&na.bytes)
                .then_with(|| nb.is_dir().cmp(&na.is_dir()))
                .then_with(|| {
                    let sa = name_of(a);
                    let sb = name_of(b);
                    if sa.is_ascii() && sb.is_ascii() {
                        sa.bytes()
                            .map(|c| c.to_ascii_lowercase())
                            .cmp(sb.bytes().map(|c| c.to_ascii_lowercase()))
                    } else {
                        sa.to_lowercase().cmp(&sb.to_lowercase())
                    }
                })
        });
    }

    /// Computes unaccounted volume bytes (typically protected OS files like `System Volume Information`,
    /// `pagefile.sys`, `hiberfil.sys`, or folders denied without admin) when scanning a drive root.
    pub fn unaccounted_bytes(&self) -> u64 {
        let scanned = self.nodes.first().map_or(0, |n| n.bytes);
        self.volume_used_bytes
            .map_or(0, |used| used.saturating_sub(scanned))
    }
}

/// Whether `text` contains `needle`, ignoring case.
pub fn contains_text(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if text.is_ascii() && needle.is_ascii() {
        return text
            .as_bytes()
            .windows(needle.len())
            .any(|part| part.eq_ignore_ascii_case(needle.as_bytes()));
    }
    text.to_lowercase().contains(&needle.to_lowercase())
}

fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
        || (!(a.is_ascii() && b.is_ascii())
            && a.chars()
                .flat_map(char::to_lowercase)
                .eq(b.chars().flat_map(char::to_lowercase)))
}

/// Lists all ready fixed and removable Windows drives with capacity and volume name.
pub fn list_drives() -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for bit in 0..26u32 {
        if mask & (1 << bit) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE {
            continue;
        }
        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide.as_ptr()),
                Some(&mut free_avail),
                Some(&mut total),
                Some(&mut total_free),
            )
        }
        .is_ok();
        if !ok || total == 0 {
            continue;
        }
        let mut vol_buf = [0u16; 261];
        let volume_name = if unsafe {
            GetVolumeInformationW(
                PCWSTR(wide.as_ptr()),
                Some(&mut vol_buf),
                None,
                None,
                None,
                None,
            )
        }
        .is_ok()
        {
            let len = vol_buf.iter().position(|&c| c == 0).unwrap_or(vol_buf.len());
            String::from_utf16_lossy(&vol_buf[..len]).trim().to_owned()
        } else {
            String::new()
        };
        drives.push(DriveInfo {
            root,
            label: format!("{letter}:"),
            volume_name,
            total_bytes: total,
            free_bytes: total_free,
            used_bytes: total.saturating_sub(total_free),
            is_removable: dtype == DRIVE_REMOVABLE,
        });
    }
    drives
}

/// Opens the native Windows folder picker dialog (non-blocking when run on a worker thread).
pub fn pick_folder() -> Option<PathBuf> {
    use windows::Win32::{
        System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree},
        UI::Shell::{
            FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog,
            IFileOpenDialog, SIGDN_FILESYSPATH,
        },
        UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
    };
    let _com = audit::ComApartment::enter();
    unsafe {
        // The window just clicked owns the dialog: it stays behind and cannot open a second one.
        let window = GetForegroundWindow();
        let mut process = 0;
        GetWindowThreadProcessId(window, Some(&mut process));
        let owner = (process == std::process::id()).then_some(window);
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)
            .ok()?;
        dialog.Show(owner).ok()?;
        let item = dialog.GetResult().ok()?;
        let raw = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let path_str = raw.to_string().ok();
        CoTaskMemFree(Some(raw.0.cast()));
        path_str
            .filter(|s| !s.trim().is_empty())
            .map(|s| PathBuf::from(audit::clean_path_str(&s)))
    }
}

fn volume_space(root: &Path) -> Option<(u64, u64)> {
    let cleaned = audit::clean_path_str(&root.to_string_lossy());
    if cleaned.len() != 3 || !cleaned.ends_with('\\') {
        return None;
    }
    let wide: Vec<u16> = cleaned.encode_utf16().chain(Some(0)).collect();
    let mut total = 0u64;
    let mut free = 0u64;
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), None, Some(&mut total), Some(&mut free)) }
        .ok()?;
    (total > 0).then_some((total, total.saturating_sub(free)))
}

fn open_device_no_access(device_path: &str) -> Option<HANDLE> {
    let wide: Vec<u16> = device_path.encode_utf16().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0, // `FILE_ANY_ACCESS` metadata-only handle works without administrator rights.
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()?;
    if handle.is_invalid() || handle == INVALID_HANDLE_VALUE {
        None
    } else {
        Some(handle)
    }
}

fn query_seek_penalty_handle(handle: HANDLE) -> Option<bool> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&raw const query).cast()),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some((&raw mut desc).cast()),
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .is_ok();
    ok.then_some(desc.IncursSeekPenalty)
}

/// Detects without admin rights whether `root` sits on a rotational HDD (`Some(true)`) or
/// SSD/NVMe (`Some(false)`). Returns `None` if the storage driver does not expose seek penalty.
pub fn drive_has_seek_penalty(root: &Path) -> Option<bool> {
    let label = audit::drive_label(root)?;
    let vol_path = format!(r"\\.\{label}");
    let vol_handle = open_device_no_access(&vol_path)?;
    let direct = query_seek_penalty_handle(vol_handle);
    if direct.is_some() {
        unsafe {
            let _ = CloseHandle(vol_handle);
        }
        return direct;
    }

    let mut extents = VOLUME_DISK_EXTENTS::default();
    let mut returned = 0u32;
    let answer = unsafe {
        DeviceIoControl(
            vol_handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some((&raw mut extents).cast()),
            std::mem::size_of::<VOLUME_DISK_EXTENTS>() as u32,
            Some(&mut returned),
            None,
        )
    };
    // A volume spread over several disks does not fit, but the first disk is still filled in.
    let has_extents = answer
        .map_or_else(|e| e.code() == ERROR_MORE_DATA.to_hresult(), |()| true);
    unsafe {
        let _ = CloseHandle(vol_handle);
    }
    if !has_extents || extents.NumberOfDiskExtents == 0 {
        return None;
    }
    let phys_path = format!(r"\\.\PhysicalDrive{}", extents.Extents[0].DiskNumber);
    let phys_handle = open_device_no_access(&phys_path)?;
    let result = query_seek_penalty_handle(phys_handle);
    unsafe {
        let _ = CloseHandle(phys_handle);
    }
    result
}

/// Resolves physical disk bytes for NTFS-compressed or sparse files only (never called on normal files).
fn compressed_or_sparse_size(
    dir_wide: &[u16],
    name_slice: &[u16],
    scratch: &mut Vec<u16>,
    fallback: u64,
) -> u64 {
    scratch.clear();
    scratch.extend_from_slice(dir_wide);
    if scratch.last().copied() != Some(b'\\' as u16) {
        scratch.push(b'\\' as u16);
    }
    scratch.extend_from_slice(name_slice);
    scratch.push(0);
    let mut high = 0u32;
    let low = unsafe { GetCompressedFileSizeW(PCWSTR(scratch.as_ptr()), Some(&mut high)) };
    if low == INVALID_FILE_SIZE && unsafe { GetLastError() } != NO_ERROR {
        fallback
    } else {
        (u64::from(high) << 32) | u64::from(low)
    }
}

type PendingDir = (NodeId, Vec<u16>);

/// Folders still to be read and how many are being read right now.
struct DirQueue {
    state: Mutex<(Vec<PendingDir>, usize)>,
    changed: Condvar,
}

impl DirQueue {
    fn new(root_wide: Vec<u16>) -> Self {
        Self {
            state: Mutex::new((vec![(0, root_wide)], 0)),
            changed: Condvar::new(),
        }
    }

    /// Takes the newest folder first: the queue stays short and a mechanical disk reads folders
    /// that sit close together.
    fn pop(&self) -> Option<PendingDir> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(item) = st.0.pop() {
                st.1 += 1;
                return Some(item);
            }
            if st.1 == 0 {
                return None;
            }
            st = self.changed.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn finish(&self, new_dirs: &mut Vec<PendingDir>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let added = new_dirs.len();
        st.0.append(new_dirs);
        st.1 -= 1;
        let ended = st.1 == 0 && st.0.is_empty();
        drop(st);
        if ended || added > 1 {
            self.changed.notify_all();
        } else if added == 1 {
            self.changed.notify_one();
        }
    }

    fn ended(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.0.is_empty() && st.1 == 0
    }
}

#[derive(Default)]
struct ScanCounters {
    bytes: AtomicU64,
    files: AtomicU64,
    denied: AtomicUsize,
    cloud_files: AtomicU64,
    cloud_bytes: AtomicU64,
}

impl ScanCounters {
    fn snapshot(&self) -> DiskScanProgress {
        DiskScanProgress {
            bytes: self.bytes.load(Ordering::Relaxed),
            files: self.files.load(Ordering::Relaxed),
        }
    }
}

struct ScannedChild {
    /// Where the name ends in `DirReader::names`; it starts where the previous one ended.
    name_end: usize,
    is_dir: bool,
    kind: FileCategory,
    bytes: u64,
}

/// Reads one folder at a time, reusing its buffers for every folder of the drive.
#[derive(Default)]
struct DirReader {
    children: Vec<ScannedChild>,
    names: String,
    /// Full paths of the subfolders, in the order they appear in `children`.
    subdirs: Vec<Vec<u16>>,
    pattern: Vec<u16>,
    scratch: Vec<u16>,
}

impl DirReader {
    /// Fills the buffers with the content of `dir`. Returns `false` when part of it is unreadable.
    fn read(&mut self, dir: &[u16], cancel: &AtomicBool, counters: &ScanCounters) -> bool {
        self.children.clear();
        self.names.clear();
        self.subdirs.clear();
        self.pattern.clear();
        self.pattern.extend_from_slice(dir);
        if self.pattern.last() != Some(&(b'\\' as u16)) {
            self.pattern.push(b'\\' as u16);
        }
        let prefix_len = self.pattern.len();
        self.pattern.extend([b'*' as u16, 0]);

        let mut find_data = WIN32_FIND_DATAW::default();
        let found = unsafe {
            FindFirstFileExW(
                PCWSTR(self.pattern.as_ptr()),
                FindExInfoBasic,
                (&raw mut find_data).cast(),
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        let handle = match found {
            Ok(handle) => handle,
            // An empty drive root has no entries at all, not even `.` and `..`.
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return true,
            Err(_) => {
                counters.denied.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };

        let (mut bytes, mut files) = (0u64, 0u64);
        let (mut cloud_bytes, mut cloud_files) = (0u64, 0u64);
        let mut complete = true;
        let mut ticks = 0u32;
        loop {
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(256) && cancel.load(Ordering::Relaxed) {
                break;
            }
            let attrs = find_data.dwFileAttributes;
            let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
            let tag = if is_reparse { find_data.dwReserved0 } else { 0 };
            let is_link = is_reparse && !cleanup::is_cloud_reparse_tag(tag);
            if !is_link && !sizes::is_dot_entry(&find_data.cFileName) {
                let name = &find_data.cFileName;
                let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())];
                let name_start = self.names.len();
                self.names.extend(
                    char::decode_utf16(name.iter().copied())
                        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
                );
                let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
                let mut child = ScannedChild {
                    name_end: self.names.len(),
                    is_dir,
                    kind: FileCategory::Other,
                    bytes: 0,
                };
                if is_dir {
                    let mut path = Vec::with_capacity(prefix_len + name.len());
                    path.extend_from_slice(&self.pattern[..prefix_len]);
                    path.extend_from_slice(name);
                    self.subdirs.push(path);
                } else {
                    let logical = (u64::from(find_data.nFileSizeHigh) << 32)
                        | u64::from(find_data.nFileSizeLow);
                    files += 1;
                    child.kind = classify_file(&self.names[name_start..]);
                    if sizes::is_cloud_only_placeholder(attrs, tag) {
                        // Listed with zero bytes: it exists but takes no space on this drive.
                        cloud_files += 1;
                        cloud_bytes = cloud_bytes.saturating_add(logical);
                    } else {
                        child.bytes = if attrs & FILE_ATTRIBUTE_COMPRESSED_OR_SPARSE != 0 {
                            compressed_or_sparse_size(dir, name, &mut self.scratch, logical)
                        } else {
                            logical
                        };
                        bytes = bytes.saturating_add(child.bytes);
                    }
                }
                self.children.push(child);
            }
            if let Err(e) = unsafe { FindNextFileW(handle, &mut find_data) } {
                complete = e.code() == ERROR_NO_MORE_FILES.to_hresult();
                break;
            }
        }
        unsafe {
            let _ = FindClose(handle);
        }

        counters.bytes.fetch_add(bytes, Ordering::Relaxed);
        counters.files.fetch_add(files, Ordering::Relaxed);
        counters.cloud_files.fetch_add(cloud_files, Ordering::Relaxed);
        counters.cloud_bytes.fetch_add(cloud_bytes, Ordering::Relaxed);
        if !complete {
            counters.denied.fetch_add(1, Ordering::Relaxed);
        }
        complete
    }
}

struct ScanArena {
    nodes: Vec<DiskNode>,
    names: String,
}

impl ScanArena {
    /// Adds what `reader` found inside `dir_id` and queues its subfolders in `pending`.
    ///
    /// Every call adds its nodes in one go, so the children of a folder have consecutive ids
    /// `base..base + count`, and `children[i] == i + 1` holds until the final sorting.
    fn add(
        &mut self,
        dir_id: NodeId,
        reader: &mut DirReader,
        complete: bool,
        pending: &mut Vec<PendingDir>,
    ) {
        let base = self.nodes.len();
        // Ids and name positions are `u32`. A folder that does not fit stays out as a whole.
        let fits = NodeId::try_from(base + reader.children.len()).is_ok_and(|end| end < NO_PARENT)
            && u32::try_from(self.names.len() + reader.names.len()).is_ok();
        if !complete || !fits {
            self.nodes[dir_id as usize].set_partial(true);
        }
        if !fits || reader.children.is_empty() {
            return;
        }
        let names_base = self.names.len();
        self.names.push_str(&reader.names);
        self.nodes[dir_id as usize].first_child = (base - 1) as u32;
        self.nodes[dir_id as usize].child_count = reader.children.len() as u32;
        let mut name_start = names_base;
        let mut subdirs = reader.subdirs.drain(..);
        for child in &reader.children {
            if child.is_dir
                && let Some(path) = subdirs.next()
            {
                pending.push((self.nodes.len() as NodeId, path));
            }
            self.nodes.push(DiskNode::new(
                child.bytes,
                dir_id,
                name_start as u32,
                child.is_dir,
                child.kind,
            ));
            name_start = names_base + child.name_end;
        }
    }
}

/// Number of reading threads: `(while other work has priority, when the user is waiting)`.
fn worker_counts(seek_penalty: Option<bool>) -> (usize, usize) {
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    match seek_penalty {
        // Several threads make a mechanical disk jump around and take longer.
        Some(true) => (1, 2),
        Some(false) => (cores.clamp(1, 2), (cores / 2).clamp(2, 6)),
        // Many USB enclosures do not say what is inside, and it may be a mechanical disk.
        None => (1, (cores / 2).clamp(2, 4)),
    }
}

/// Scans `root` (a drive or any folder) in parallel with background priority. While `gentle` is
/// set only a few threads run; clearing it during the scan puts the remaining ones to work.
pub fn scan_disk(
    root: &Path,
    gentle: &AtomicBool,
    cancel: &AtomicBool,
    progress: impl Fn(DiskScanProgress),
) -> Result<DiskTree, String> {
    let cleaned = audit::clean_path_str(&root.to_string_lossy());
    let root_path = PathBuf::from(&cleaned);
    if !root_path.is_dir() {
        return Err(format!("A pasta ou unidade \"{cleaned}\" não está disponível."));
    }

    let started = Instant::now();
    let vol_space = volume_space(&root_path);
    let root_name = root_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cleaned.trim_end_matches('\\').to_owned());

    let queue = DirQueue::new(sizes::to_extended_wide(&cleaned));
    let counters = ScanCounters::default();
    let arena = Mutex::new(ScanArena {
        nodes: vec![DiskNode::new(0, NO_PARENT, 0, true, FileCategory::Other)],
        names: root_name,
    });

    let (few, all) = worker_counts(drive_has_seek_penalty(&root_path));
    let work = |idx: usize| {
        audit::use_background_priority();
        while idx >= few && gentle.load(Ordering::Relaxed) {
            if queue.ended() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut reader = DirReader::default();
        let mut pending = Vec::new();
        while let Some((dir_id, dir)) = queue.pop() {
            if !cancel.load(Ordering::Relaxed) {
                let complete = reader.read(&dir, cancel, &counters);
                let mut arena = arena.lock().unwrap_or_else(|e| e.into_inner());
                arena.add(dir_id, &mut reader, complete, &mut pending);
            }
            queue.finish(&mut pending);
        }
    };
    std::thread::scope(|scope| {
        let work = &work;
        let handles: Vec<_> = (0..all).map(|idx| scope.spawn(move || work(idx))).collect();
        let mut last = Instant::now();
        while !handles.iter().all(|h| h.is_finished()) {
            std::thread::sleep(Duration::from_millis(15));
            if last.elapsed() >= Duration::from_millis(120) {
                last = Instant::now();
                progress(counters.snapshot());
            }
        }
    });

    if cancel.load(Ordering::Relaxed) {
        return Err("Análise de disco cancelada.".into());
    }

    let ScanArena {
        mut nodes,
        mut names,
    } = arena.into_inner().unwrap_or_else(|e| e.into_inner());
    aggregate(&mut nodes);
    nodes.shrink_to_fit();
    names.shrink_to_fit();
    let children: Vec<NodeId> = (1..nodes.len() as u32).collect();

    let mut tree = DiskTree {
        root_path,
        nodes,
        children,
        names,
        volume_used_bytes: vol_space.map(|(_, u)| u),
        denied_dirs: counters.denied.into_inner(),
        cloud_only_files: counters.cloud_files.into_inner(),
        cloud_only_bytes: counters.cloud_bytes.into_inner(),
        elapsed_ms: 0,
        scanned_at: audit::now(),
    };
    for id in 0..tree.nodes.len() {
        if tree.nodes[id].child_count > 1 {
            tree.sort_children(id as NodeId);
        }
    }
    tree.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(tree)
}

/// Adds the numbers of every node to its folder and finds the main file type of each folder.
/// Children always come after their folder, so one pass from the end is enough.
fn aggregate(nodes: &mut [DiskNode]) {
    const KINDS: usize = FileCategory::ALL.len();
    let mut slots = vec![0u32; nodes.len()];
    let mut dirs = 0usize;
    for (slot, node) in slots.iter_mut().zip(nodes.iter()) {
        if node.is_dir() {
            *slot = dirs as u32;
            dirs += 1;
        }
    }
    let mut by_kind = vec![[0u64; KINDS]; dirs];
    for id in (0..nodes.len()).rev() {
        if nodes[id].is_dir() {
            let totals = by_kind[slots[id] as usize];
            let main = (0..KINDS)
                .max_by_key(|&k| totals[k])
                .filter(|&k| totals[k] > 0)
                .map_or(FileCategory::Other, |k| FileCategory::ALL[k]);
            nodes[id].set_kind(main);
        }
        let node = nodes[id];
        let Some(parent_id) = node.parent() else {
            continue;
        };
        let parent_slot = slots[parent_id as usize] as usize;
        if node.is_dir() {
            let totals = by_kind[slots[id] as usize];
            for (sum, bytes) in by_kind[parent_slot].iter_mut().zip(totals) {
                *sum = sum.saturating_add(bytes);
            }
        } else {
            let sum = &mut by_kind[parent_slot][node.kind() as usize];
            *sum = sum.saturating_add(node.bytes);
        }
        let parent = &mut nodes[parent_id as usize];
        parent.bytes = parent.bytes.saturating_add(node.bytes);
        parent.files = parent.files.saturating_add(node.files);
        parent.add_dirs(node.dirs().saturating_add(u32::from(node.is_dir())));
        if node.partial() {
            parent.set_partial(true);
        }
    }
}

/// File types the map tells apart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum FileCategory {
    GameData,
    Program,
    Media,
    Archive,
    Document,
    Other,
}

impl FileCategory {
    pub const ALL: [Self; 6] = [
        Self::GameData,
        Self::Program,
        Self::Media,
        Self::Archive,
        Self::Document,
        Self::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::GameData => "Dados de jogos e apps",
            Self::Program => "Programas",
            Self::Media => "Fotos, vídeos e músicas",
            Self::Archive => "Compactados e imagens de disco",
            Self::Document => "Documentos e código",
            Self::Other => "Outros",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::GameData => "Dados",
            Self::Program => "Programas",
            Self::Media => "Mídia",
            Self::Archive => "Compactados",
            Self::Document => "Documentos",
            Self::Other => "Outros",
        }
    }
}

fn classify_file(name: &str) -> FileCategory {
    const LONGEST: usize = 8;
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return FileCategory::Other;
    };
    if stem.is_empty() || ext.len() > LONGEST {
        return FileCategory::Other;
    }
    let mut lower = [0u8; LONGEST];
    lower[..ext.len()].copy_from_slice(ext.as_bytes());
    lower.make_ascii_lowercase();
    match &lower[..ext.len()] {
        b"mp4" | b"mkv" | b"avi" | b"mov" | b"webm" | b"wmv" | b"flv" | b"m4v" | b"mp3" | b"wav"
        | b"flac" | b"ogg" | b"opus" | b"m4a" | b"aac" | b"png" | b"jpg" | b"jpeg" | b"webp"
        | b"avif" | b"bmp" | b"gif" | b"tif" | b"tiff" | b"tga" | b"dds" | b"psd" | b"raw"
        | b"cr2" | b"nef" | b"dng" | b"heic" => FileCategory::Media,
        b"zip" | b"7z" | b"rar" | b"tar" | b"gz" | b"xz" | b"zst" | b"bz2" | b"iso" | b"img"
        | b"vhd" | b"vhdx" | b"vmdk" | b"cab" | b"wim" | b"esd" => FileCategory::Archive,
        b"exe" | b"dll" | b"sys" | b"msi" | b"msix" | b"appx" | b"pdb" | b"lib" | b"ocx"
        | b"rlib" | b"pyd" | b"node" => FileCategory::Program,
        b"pak" | b"vpk" | b"bin" | b"dat" | b"wad" | b"client" | b"bundle" | b"assets"
        | b"ress" | b"ucas" | b"utoc" | b"ba2" | b"bsa" | b"bik" | b"bk2" | b"rpf" | b"archive"
        | b"cache" | b"forge" | b"pck" | b"wem" | b"db" | b"sqlite" => FileCategory::GameData,
        b"pdf" | b"doc" | b"docx" | b"xls" | b"xlsx" | b"ppt" | b"pptx" | b"odt" | b"epub"
        | b"txt" | b"md" | b"json" | b"xml" | b"yaml" | b"yml" | b"toml" | b"rs" | b"js" | b"ts"
        | b"py" | b"cs" | b"c" | b"cpp" | b"h" | b"hpp" | b"java" | b"html" | b"css" | b"sql"
        | b"csv" | b"log" => FileCategory::Document,
        _ => FileCategory::Other,
    }
}

/// Axis-aligned rectangle in logical screen pixels for pure treemap layout.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LayoutRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl LayoutRect {
    pub fn area(self) -> f32 {
        self.w.max(0.0) * self.h.max(0.0)
    }
}

/// One laid-out rectangle inside a squarified treemap.
#[derive(Clone, Debug)]
pub struct TreemapTile {
    pub rect: LayoutRect,
    /// `Some(node_id)` for a real node, or `None` for a collapsed "+ N outros itens" tail block.
    pub node_id: Option<NodeId>,
    /// Index of the top-level group under the current view root (for consistent folder coloring).
    pub group_idx: usize,
    /// Nesting depth relative to the current view root (`0` = direct child, `1` = grandchild).
    pub depth: u8,
    /// True when this tile is a folder container whose inner children are also laid out inside it.
    pub is_container: bool,
    pub bytes: u64,
    pub other_count: usize,
}

/// Strip at the top of a container tile where its name goes.
pub const CONTAINER_HEADER: f32 = 19.0;
const CONTAINER_PAD: f32 = 3.0;
const MIN_CONTAINER_W: f32 = 70.0;
const MIN_CONTAINER_H: f32 = 54.0;
/// Smaller blocks cannot be told apart nor clicked, so they are summed up in one.
const MIN_TILE_AREA: f32 = 110.0;
/// Keeps large windows from drawing tens of thousands of blocks.
const MAX_TILES: f32 = 2500.0;
const MAX_DEPTH: u8 = 6;

/// Squarified treemap of `view_root` inside `bounds`. Folders with enough room show what is
/// inside them, level after level, and come before their content in the answer.
pub fn compute_treemap(tree: &DiskTree, view_root: NodeId, bounds: LayoutRect) -> Vec<TreemapTile> {
    let mut tiles = Vec::new();
    if bounds.w >= 4.0 && bounds.h >= 4.0 {
        let min_area = MIN_TILE_AREA.max(bounds.area() / MAX_TILES);
        lay_out_folder(tree, view_root, bounds, min_area, 0, None, &mut tiles);
    }
    tiles
}

fn lay_out_folder(
    tree: &DiskTree,
    folder: NodeId,
    bounds: LayoutRect,
    min_area: f32,
    depth: u8,
    group: Option<usize>,
    out: &mut Vec<TreemapTile>,
) {
    let children = tree.children_of(folder);
    for mut tile in squarify_children(tree, children, bounds, min_area, depth, group) {
        let inside = tile.node_id.filter(|&id| {
            depth < MAX_DEPTH
                && tile.rect.w >= MIN_CONTAINER_W
                && tile.rect.h >= MIN_CONTAINER_H
                && tree.node(id).is_some_and(|n| n.is_dir() && n.bytes > 0)
        });
        tile.is_container = inside.is_some();
        let (rect, group) = (tile.rect, tile.group_idx);
        out.push(tile);
        if let Some(id) = inside {
            let inner = LayoutRect {
                x: rect.x + CONTAINER_PAD,
                y: rect.y + CONTAINER_HEADER,
                w: rect.w - 2.0 * CONTAINER_PAD,
                h: rect.h - CONTAINER_HEADER - CONTAINER_PAD,
            };
            lay_out_folder(tree, id, inner, min_area, depth + 1, Some(group), out);
        }
    }
}

struct WeightedItem {
    node_id: Option<NodeId>,
    group_idx: usize,
    bytes: u64,
    other_count: usize,
}

fn squarify_children(
    tree: &DiskTree,
    children: &[NodeId],
    bounds: LayoutRect,
    min_area: f32,
    depth: u8,
    fixed_group: Option<usize>,
) -> Vec<TreemapTile> {
    let total_area = bounds.area();
    if total_area < 4.0 {
        return Vec::new();
    }
    let total_bytes: u64 = children
        .iter()
        .filter_map(|&cid| tree.node(cid))
        .fold(0, |sum, n| sum.saturating_add(n.bytes));
    if total_bytes == 0 {
        return Vec::new();
    }

    let min_bytes_for_tile =
        (f64::from(min_area) / f64::from(total_area) * total_bytes as f64).ceil() as u64;
    let mut items: Vec<WeightedItem> = Vec::new();
    let mut other_bytes = 0u64;
    let mut other_count = 0usize;

    for (idx, &cid) in children.iter().enumerate() {
        let Some(n) = tree.node(cid) else {
            continue;
        };
        if n.bytes == 0 {
            continue;
        }
        if n.bytes >= min_bytes_for_tile || items.is_empty() {
            items.push(WeightedItem {
                node_id: Some(cid),
                group_idx: fixed_group.unwrap_or(idx),
                bytes: n.bytes,
                other_count: 0,
            });
        } else {
            other_bytes = other_bytes.saturating_add(n.bytes);
            other_count += 1;
        }
    }
    if other_count > 0 && other_bytes > 0 {
        // The packing needs the items in order of size, or it leaves slivers nobody can see.
        let pos = items.partition_point(|item| item.bytes >= other_bytes);
        let rest = WeightedItem {
            node_id: None,
            group_idx: fixed_group.unwrap_or(items.len()),
            bytes: other_bytes,
            other_count,
        };
        items.insert(pos, rest);
    }
    if items.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(items.len());
    squarify_slice(&items, total_bytes as f64, bounds, depth, &mut out);
    out
}

/// Standard Bruls-Huizing-van Wijk squarified treemap strip packer.
fn squarify_slice(
    mut items: &[WeightedItem],
    mut remaining_bytes: f64,
    mut rect: LayoutRect,
    depth: u8,
    out: &mut Vec<TreemapTile>,
) {
    while !items.is_empty() && remaining_bytes > 0.0 && rect.w > 0.5 && rect.h > 0.5 {
        let short_side = rect.w.min(rect.h) as f64;
        let area_scale = (rect.w as f64 * rect.h as f64) / remaining_bytes;

        let mut row_end = 1usize;
        let mut row_bytes = items[0].bytes as f64;
        let mut best_worst = worst_aspect(items, 1, row_bytes, area_scale, short_side);

        while row_end < items.len() {
            let next_bytes = row_bytes + items[row_end].bytes as f64;
            let next_worst = worst_aspect(items, row_end + 1, next_bytes, area_scale, short_side);
            if next_worst <= best_worst {
                row_end += 1;
                row_bytes = next_bytes;
                best_worst = next_worst;
            } else {
                break;
            }
        }

        let row_area = row_bytes * area_scale;
        let horizontal_strip = rect.w >= rect.h;
        if horizontal_strip {
            // Lay out a vertical column on the left side of `rect`.
            let col_w = ((row_area / rect.h as f64) as f32).clamp(0.0, rect.w);
            let mut y = rect.y;
            for (i, item) in items[..row_end].iter().enumerate() {
                let frac = if row_bytes > 0.0 {
                    item.bytes as f64 / row_bytes
                } else {
                    0.0
                };
                let item_h = if i + 1 == row_end {
                    (rect.y + rect.h - y).max(0.0)
                } else {
                    (rect.h as f64 * frac) as f32
                };
                out.push(TreemapTile {
                    rect: LayoutRect {
                        x: rect.x,
                        y,
                        w: col_w,
                        h: item_h,
                    },
                    node_id: item.node_id,
                    group_idx: item.group_idx,
                    depth,
                    is_container: false,
                    bytes: item.bytes,
                    other_count: item.other_count,
                });
                y += item_h;
            }
            rect.x += col_w;
            rect.w = (rect.w - col_w).max(0.0);
        } else {
            // Lay out a horizontal row on the top side of `rect`.
            let row_h = ((row_area / rect.w as f64) as f32).clamp(0.0, rect.h);
            let mut x = rect.x;
            for (i, item) in items[..row_end].iter().enumerate() {
                let frac = if row_bytes > 0.0 {
                    item.bytes as f64 / row_bytes
                } else {
                    0.0
                };
                let item_w = if i + 1 == row_end {
                    (rect.x + rect.w - x).max(0.0)
                } else {
                    (rect.w as f64 * frac) as f32
                };
                out.push(TreemapTile {
                    rect: LayoutRect {
                        x,
                        y: rect.y,
                        w: item_w,
                        h: row_h,
                    },
                    node_id: item.node_id,
                    group_idx: item.group_idx,
                    depth,
                    is_container: false,
                    bytes: item.bytes,
                    other_count: item.other_count,
                });
                x += item_w;
            }
            rect.y += row_h;
            rect.h = (rect.h - row_h).max(0.0);
        }

        items = &items[row_end..];
        remaining_bytes = (remaining_bytes - row_bytes).max(0.0);
    }
}

fn worst_aspect(
    items: &[WeightedItem],
    count: usize,
    row_bytes: f64,
    area_scale: f64,
    short_side: f64,
) -> f64 {
    if count == 0 || row_bytes <= 0.0 || short_side <= 0.0 {
        return f64::INFINITY;
    }
    let s = row_bytes * area_scale;
    let w2 = short_side * short_side;
    let max_r = (items[0].bytes as f64) * area_scale;
    let min_r = (items[count - 1].bytes as f64) * area_scale;
    if min_r <= 0.0 {
        return f64::INFINITY;
    }
    let a = (w2 * max_r) / (s * s);
    let b = (s * s) / (w2 * min_r);
    a.max(b)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn scans_tree_aggregates_sorts_and_detaches_cleanly() {
        let base = audit::test_dir().join(format!(
            "rastro-diskmap-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let alpha = base.join("Alpha");
        let beta = base.join("Beta").join("Nested");
        fs::create_dir_all(&alpha).unwrap();
        fs::create_dir_all(&beta).unwrap();
        fs::write(alpha.join("small.txt"), vec![1u8; 500]).unwrap();
        fs::write(beta.join("huge.pak"), vec![2u8; 10_000]).unwrap();
        fs::write(base.join("root.bin"), vec![3u8; 2_000]).unwrap();

        let cancel = AtomicBool::new(false);
        let mut tree = scan_disk(&base, &AtomicBool::new(false), &cancel, |_| {}).unwrap();
        assert_eq!(tree.node(0).unwrap().bytes, 12_500);
        assert_eq!(tree.node(0).unwrap().files, 3);
        // Children sorted descending: Beta (10_000), root.bin (2_000), Alpha (500).
        let top: Vec<_> = tree
            .children_of(0)
            .iter()
            .map(|&id| (tree.node_name(id).to_owned(), tree.node(id).unwrap().bytes))
            .collect();
        assert_eq!(
            top,
            vec![
                ("Beta".into(), 10_000),
                ("root.bin".into(), 2_000),
                ("Alpha".into(), 500),
            ]
        );

        // Full path reconstruction and lookup round-trip
        let nested_id = tree.find_path(&beta.join("huge.pak")).unwrap();
        assert_eq!(tree.full_path(nested_id), beta.join("huge.pak"));
        assert_eq!(tree.breadcrumb(nested_id).len(), 4);

        // Detaching Beta updates root immediately
        let beta_id = tree.find_path(&base.join("Beta")).unwrap();
        assert!(tree.detach_node(beta_id));
        assert_eq!(tree.node(0).unwrap().bytes, 2_500);
        assert_eq!(tree.node(0).unwrap().files, 2);

        // Cancelled scan returns error
        cancel.store(true, Ordering::Relaxed);
        assert!(scan_disk(&base, &AtomicBool::new(true), &cancel, |_| {}).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn treemap_packs_within_bounds_and_collapses_tiny_tail() {
        assert_eq!(std::mem::size_of::<DiskNode>(), 32);
        let mut names = String::from("C:");
        let mut root = DiskNode::new(1000, NO_PARENT, 0, true, FileCategory::Other);
        root.set_dirs(1);
        root.first_child = 0;
        root.child_count = 120;
        let mut nodes = vec![root];
        let mut children = Vec::with_capacity(120);
        for i in 0..120u32 {
            let bytes = if i == 0 {
                600
            } else if i == 1 {
                281
            } else {
                1
            };
            let id = nodes.len() as NodeId;
            let name_start = names.len() as u32;
            names.push_str(&format!("item-{i}.bin"));
            nodes.push(DiskNode::new(bytes, 0, name_start, false, FileCategory::Other));
            children.push(id);
        }
        let tree = DiskTree {
            root_path: PathBuf::from(r"C:\"),
            nodes,
            children,
            names,
            volume_used_bytes: Some(1200),
            denied_dirs: 0,
            cloud_only_files: 0,
            cloud_only_bytes: 0,
            elapsed_ms: 10,
            scanned_at: audit::now(),
        };
        let bounds = LayoutRect {
            x: 10.0,
            y: 20.0,
            w: 200.0,
            h: 125.0,
        };
        let tiles = compute_treemap(&tree, 0, bounds);
        assert!(!tiles.is_empty());
        assert!(tiles.iter().any(|t| t.node_id.is_none()), "tiny tail should collapse");
        for tile in &tiles {
            assert!(tile.rect.x >= bounds.x - 0.1);
            assert!(tile.rect.y >= bounds.y - 0.1);
            assert!(tile.rect.x + tile.rect.w <= bounds.x + bounds.w + 0.5);
            assert!(tile.rect.y + tile.rect.h <= bounds.y + bounds.h + 0.5);
        }
        assert_eq!(tree.unaccounted_bytes(), 200);
    }

    #[test]
    fn list_drives_finds_system_drive() {
        let drives = list_drives();
        assert!(!drives.is_empty());
        assert!(drives.iter().any(|d| d.total_bytes > 0));
    }

    #[test]
    #[ignore]
    fn live_disk_scan_diagnostic() {
        let drives = list_drives();
        for d in &drives {
            let media = match drive_has_seek_penalty(Path::new(&d.root)) {
                Some(true) => "HDD",
                Some(false) => "SSD",
                None => "auto",
            };
            println!(
                "DRIVE {} ({}, {media}) — {} / {} usados ({} livres)",
                d.root,
                d.volume_name,
                audit::bytes(d.used_bytes),
                audit::bytes(d.total_bytes),
                audit::bytes(d.free_bytes)
            );
        }
        let target = drives
            .iter()
            .find(|d| Some(d.label.clone()) == std::env::var("RASTRO_TEST_DRIVE").ok())
            .or_else(|| drives.first())
            .unwrap();
        let idle = AtomicBool::new(false);
        let tree = scan_disk(Path::new(&target.root), &idle, &idle, |_| {}).unwrap();
        let root = tree.node(0).unwrap();
        println!(
            "SCANNED {} in {}ms | {} ({} arquivos, {} pastas, {} negadas, {} nuvem, +{} protegido) | RAM={}",
            target.root,
            tree.elapsed_ms,
            audit::bytes(root.bytes),
            root.files,
            root.dirs(),
            tree.denied_dirs,
            tree.cloud_only_files,
            audit::bytes(tree.unaccounted_bytes()),
            audit::bytes(tree.memory_bytes() as u64)
        );
        for &cid in tree.children_of(0).iter().take(8) {
            let n = tree.node(cid).unwrap();
            println!(
                "  {:<35} {:>10} ({} arq)",
                tree.node_name(cid),
                audit::bytes(n.bytes),
                n.files
            );
        }
    }

    /// Builds a tree from `(path, bytes)`. A path that ends in `\\` is an empty folder.
    pub(crate) fn tree_of(root: &str, files: &[(&str, u64)]) -> DiskTree {
        use std::collections::BTreeMap;
        let mut folders: BTreeMap<String, Vec<(String, Option<u64>)>> = BTreeMap::new();
        folders.entry(String::new()).or_default();
        for (path, bytes) in files {
            let mut folder = String::new();
            let mut parts = path.trim_end_matches('\\').split('\\').peekable();
            while let Some(part) = parts.next() {
                let is_dir = parts.peek().is_some() || path.ends_with('\\');
                let siblings = folders.entry(folder.clone()).or_default();
                if !siblings.iter().any(|(name, _)| name == part) {
                    siblings.push((part.to_owned(), (!is_dir).then_some(*bytes)));
                }
                folder = format!("{folder}{part}\\");
            }
        }
        let mut names = root.to_owned();
        let mut nodes = vec![DiskNode::new(0, NO_PARENT, 0, true, FileCategory::Other)];
        let mut open = std::collections::VecDeque::from([(0u32, String::new())]);
        while let Some((id, folder)) = open.pop_front() {
            let children = folders.remove(&folder).unwrap_or_default();
            nodes[id as usize].first_child = nodes.len() as u32 - 1;
            nodes[id as usize].child_count = children.len() as u32;
            for (name, bytes) in children {
                let kind = classify_file(&name);
                if bytes.is_none() {
                    open.push_back((nodes.len() as u32, format!("{folder}{name}\\")));
                }
                let start = names.len() as u32;
                names.push_str(&name);
                let kind = if bytes.is_some() { kind } else { FileCategory::Other };
                nodes.push(DiskNode::new(bytes.unwrap_or(0), id, start, bytes.is_none(), kind));
            }
        }
        aggregate(&mut nodes);
        let mut tree = DiskTree {
            root_path: PathBuf::from(root),
            children: (1..nodes.len() as u32).collect(),
            nodes,
            names,
            volume_used_bytes: None,
            denied_dirs: 0,
            cloud_only_files: 0,
            cloud_only_bytes: 0,
            elapsed_ms: 0,
            scanned_at: 0,
        };
        for id in 0..tree.nodes.len() {
            tree.sort_children(id as NodeId);
        }
        tree
    }

    const SCREEN: LayoutRect = LayoutRect {
        x: 0.0,
        y: 0.0,
        w: 900.0,
        h: 600.0,
    };

    #[test]
    fn finds_paths_ignoring_case_in_any_alphabet() {
        // "İ" grows when lowercased, so byte positions of both forms do not match.
        let tree = tree_of(r"C:\", &[(r"İstanbul\Ação\foto.png", 5), (r"İstanbul2\x", 1)]);
        let found = tree.find_path(Path::new(r"c:\İSTANBUL\AÇÃO\FOTO.PNG")).unwrap();
        assert_eq!(tree.full_path(found), Path::new(r"C:\İstanbul\Ação\foto.png"));
        assert!(tree.find_path(Path::new(r"C:\İstanbul\Ação\fot")).is_none());
        assert!(tree.find_path(Path::new(r"D:\İstanbul")).is_none());
        assert_eq!(tree.find_path(Path::new(r"C:\")), Some(0));
    }

    #[test]
    fn detaching_twice_or_the_root_changes_nothing_else() {
        let mut tree = tree_of(r"C:\", &[(r"a\x.zip", 70), (r"a\b\y.zip", 20), ("c.zip", 10)]);
        let a = tree.find_path(Path::new(r"C:\a")).unwrap();
        let inner = tree.find_path(Path::new(r"C:\a\b")).unwrap();
        assert!(!tree.detach_node(0));
        assert!(tree.detach_node(inner));
        assert_eq!((tree.node(0).unwrap().bytes, tree.node(0).unwrap().files), (80, 2));
        tree.detach_node(inner);
        assert_eq!((tree.node(0).unwrap().bytes, tree.node(0).unwrap().files), (80, 2));
        assert!(tree.detach_node(a));
        assert_eq!((tree.node(0).unwrap().bytes, tree.node(0).unwrap().files), (10, 1));
        assert!(tree.find_path(Path::new(r"C:\a")).is_none());
    }

    #[test]
    fn largest_files_and_types_look_inside_every_folder() {
        let tree = tree_of(
            r"C:\",
            &[
                (r"jogos\a\dados.pak", 900),
                (r"jogos\b\dados2.pak", 300),
                (r"videos\filme.mp4", 800),
                (r"videos\clipe.mp4", 100),
                ("nota.txt", 1),
            ],
        );
        let names = |limit, needle: &str| -> Vec<(String, usize)> {
            tree.largest_files(0, limit, needle)
                .into_iter()
                .map(|(id, group)| (tree.node_name(id).to_owned(), group))
                .collect()
        };
        let expect = |list: &[(&str, usize)]| -> Vec<(String, usize)> {
            list.iter().map(|&(name, group)| (name.to_owned(), group)).collect()
        };
        assert_eq!(names(3, ""), expect(&[("dados.pak", 0), ("filme.mp4", 1), ("dados2.pak", 0)]));
        assert_eq!(names(9, "CLIPE"), expect(&[("clipe.mp4", 1)]));
        assert_eq!(names(9, "jogos"), expect(&[]));

        let kinds = tree.bytes_by_kind(0);
        assert_eq!(kinds[0], (FileCategory::GameData, 1200));
        assert_eq!(kinds[1], (FileCategory::Media, 900));
        assert_eq!(kinds.iter().map(|(_, bytes)| bytes).sum::<u64>(), 2101);
        let videos = tree.find_path(Path::new(r"C:\videos")).unwrap();
        assert_eq!(tree.node(videos).unwrap().kind(), FileCategory::Media);
        assert_eq!(tree.node(0).unwrap().kind(), FileCategory::GameData);
    }

    #[test]
    fn treemap_draws_content_inside_its_folder() {
        let tree = tree_of(
            r"C:\",
            &[(r"a\b\1.zip", 400), (r"a\b\2.zip", 200), (r"a\3.zip", 300), ("4.zip", 100)],
        );
        let tiles = compute_treemap(&tree, 0, SCREEN);
        assert_eq!(tiles.len(), 6);
        for (pos, tile) in tiles.iter().enumerate() {
            let parent = tree.node(tile.node_id.unwrap()).unwrap().parent().unwrap();
            if parent == 0 {
                continue;
            }
            let outer = tiles[..pos]
                .iter()
                .find(|t| t.node_id == Some(parent))
                .expect("the folder comes before its content");
            assert!(outer.is_container);
            assert_eq!(outer.group_idx, tile.group_idx);
            assert!(tile.rect.x >= outer.rect.x && tile.rect.y >= outer.rect.y + CONTAINER_HEADER);
            assert!(tile.rect.x + tile.rect.w <= outer.rect.x + outer.rect.w + 0.01);
            assert!(tile.rect.y + tile.rect.h <= outer.rect.y + outer.rect.h + 0.01);
        }
    }

    #[test]
    fn treemap_survives_extreme_sizes() {
        let tree = tree_of(r"C:\", &[("a", u64::MAX / 2), ("b", u64::MAX / 2), ("c", 1), ("d", 0)]);
        let tiles = compute_treemap(&tree, 0, SCREEN);
        assert!(tiles.iter().all(|t| t.rect.area().is_finite()));
        assert_eq!(tiles.iter().filter(|t| t.node_id.is_some()).count(), 2);

        let empty = tree_of(r"C:\", &[("a", 0), (r"b\", 0)]);
        assert!(compute_treemap(&empty, 0, SCREEN).is_empty());
        assert!(compute_treemap(&tree, 0, LayoutRect { w: 0.0, ..SCREEN }).is_empty());
    }

    #[test]
    fn treemap_of_many_equal_files_leaves_no_gap() {
        let files: Vec<(String, u64)> = (0..5000).map(|i| (format!("{i}.zip"), 10)).collect();
        let files: Vec<(&str, u64)> = files.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let tree = tree_of(r"C:\", &files);
        let tiles = compute_treemap(&tree, 0, SCREEN);
        let covered: f32 = tiles.iter().map(|t| t.rect.area()).sum();
        assert!((covered / SCREEN.area() - 1.0).abs() < 0.01);
        assert!(tiles.len() <= MAX_TILES as usize + 1);
        assert!(tiles.iter().all(|t| t.rect.w >= 1.0 && t.rect.h >= 1.0));
    }
}
