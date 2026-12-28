//! Full-PC disk usage scanner and squarified treemap layout engine.
//!
//! Runs without administrator privileges using parallel native NT directory enumeration
//! (`NtOpenFile` with relative parent handles + `NtQueryDirectoryFile` with
//! `FileIdFullDirectoryInformation`, falling back to `FileFullDirectoryInformation`) on
//! background-priority threads, storing the directory tree in a compact `u32`-indexed arena
//! so a drive with 1M+ files fits comfortably in memory.

use crate::{audit, cleanup, sizes};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    ffi::c_void,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_COMPRESSED,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW,
            GetDriveTypeW, GetFileInformationByHandle, GetLogicalDrives, GetVolumeInformationW,
            OPEN_EXISTING,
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

pub mod saved;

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

// Native NT constants for relative directory open and bulk enumeration.
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const SYNCHRONIZE: u32 = 0x0010_0000;
const NT_FILE_SHARE_ALL: u32 = 0x0000_0007; // READ | WRITE | DELETE
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const FILE_FULL_DIRECTORY_INFORMATION: u32 = 2;
const FILE_COMPRESSION_INFORMATION: u32 = 28;
const FILE_ID_FULL_DIRECTORY_INFORMATION: u32 = 38;

const STATUS_SUCCESS: i32 = 0;
const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;

/// 64 KiB maximum per-worker enumeration buffer (8-byte aligned via `Vec<u64>`).
/// Each directory starts with an 8 KiB slice (2 pages — fits 95%+ of folders while minimizing
/// kernel `MmProbeAndLockPages` overhead) and escalates to 64 KiB only for large directories.
const ENUM_BUF_U64S: usize = (64 * 1024) / std::mem::size_of::<u64>();
const ENUM_FIRST_BYTES: u32 = 8 * 1024;
/// Maximum leaf directories buffered per worker before flushing to the shared arena in one lock.
const LEAF_BATCH_LIMIT: usize = 32;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct IoStatusBlock {
    status_or_ptr: usize,
    information: usize,
}

#[repr(C)]
#[derive(Default)]
struct FileCompressionInfo {
    compressed_file_size: i64,
    compression_format: u16,
    compression_unit_shift: u8,
    chunk_shift: u8,
    cluster_shift: u8,
    reserved: [u8; 3],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtOpenFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        share_access: u32,
        open_options: u32,
    ) -> i32;

    fn NtQueryDirectoryFile(
        file_handle: HANDLE,
        event: HANDLE,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
        return_single_entry: u8,
        file_name: *mut UnicodeString,
        restart_scan: u8,
    ) -> i32;

    fn NtQueryInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut c_void,
        length: u32,
        file_information_class: u32,
    ) -> i32;

    fn NtClose(handle: HANDLE) -> i32;
}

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
    /// Last change of each node, in Unix seconds, 0 when unknown: of a folder, the one of the newest
    /// file inside it. Apart from the nodes, which keep their 32 bytes.
    modified: Vec<u32>,
    pub volume_used_bytes: Option<u64>,
    /// Actual allocated space on disk across scanned files, deduplicated by NTFS `FileId`.
    pub allocated_bytes: u64,
    /// Bytes shared by duplicate NTFS hardlinks (such as `WinSxS`) detected without admin rights.
    pub hardlink_saved_bytes: u64,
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

    /// Last change of a file or, for a folder, of the newest file inside it, in Unix seconds.
    pub fn modified(&self, id: NodeId) -> Option<u64> {
        self.modified.get(id as usize).filter(|&&at| at > 0).map(|&at| u64::from(at))
    }

    /// Approximate resident heap memory of the entire tree (4 flat buffers).
    #[cfg(test)]
    pub fn memory_bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<DiskNode>()
            + self.children.capacity() * std::mem::size_of::<NodeId>()
            + self.names.capacity()
            + self.modified.capacity() * std::mem::size_of::<u32>()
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

    /// Files below `folder` matching `needle` (substring of filename, case-insensitive, empty = any),
    /// `exts` (lowercase extensions without leading dot, empty = any), `bytes >= min_bytes` and, with
    /// `before`, last changed before that moment. All of them, so the caller can tell the totals, largest first.
    pub fn search_files(
        &self,
        folder: NodeId,
        needle: &str,
        exts: &[String],
        min_bytes: u64,
        before: Option<u64>,
    ) -> Vec<(NodeId, u64)> {
        self.search(folder, min_bytes, before, |node, name| {
            let ext_ok = exts.is_empty()
                || name.rsplit_once('.').is_some_and(|(stem, ext)| {
                    !stem.is_empty()
                        && !ext.is_empty()
                        && exts.iter().any(|want| same_name(ext, want))
                });
            !node.is_dir() && ext_ok && contains_text(name, needle)
        })
    }

    /// Folders below `folder` with one of these exact names (ignoring case) and at least
    /// `min_bytes`, largest first. One inside another is part of the outer one, not counted twice.
    /// With `before`, only those where no file changed since then; a folder read only in part may
    /// hide a newer file, so it does not count as old.
    pub fn search_folders(
        &self,
        folder: NodeId,
        names: &[String],
        min_bytes: u64,
        before: Option<u64>,
    ) -> Vec<(NodeId, u64)> {
        self.search(folder, min_bytes, before, |node, name| {
            node.is_dir() && names.iter().any(|want| same_name(name, want))
        })
    }

    /// Items below `folder` that match, largest first; what is inside a match is not looked at.
    fn search(
        &self,
        folder: NodeId,
        min_bytes: u64,
        before: Option<u64>,
        matches: impl Fn(&DiskNode, &str) -> bool,
    ) -> Vec<(NodeId, u64)> {
        let mut found: Vec<(NodeId, u64)> = Vec::new();
        let mut stack: Vec<NodeId> = self.children_of(folder).to_vec();
        while let Some(id) = stack.pop() {
            // A folder smaller than the minimum cannot hold a larger item.
            let Some(node) = self.node(id).filter(|n| n.bytes >= min_bytes) else {
                continue;
            };
            let old_enough = before
                .is_none_or(|before| !node.partial() && self.modified(id).is_some_and(|at| at < before));
            if old_enough && matches(node, self.node_name(id)) {
                found.push((id, node.bytes));
            } else if node.is_dir() {
                stack.extend_from_slice(self.children_of(id));
            }
        }
        found.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        found
    }

    /// Detaches `node_id` after removal, updating ancestor totals in place without rescanning.
    /// Only subtracts from `volume_used_bytes` on permanent deletion (Recycle Bin moves stay on-volume).
    pub fn detach_node(&mut self, node_id: NodeId, permanent: bool) -> bool {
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
            self.modified[anc as usize] = self
                .children_of(anc)
                .iter()
                .map(|&child| self.modified[child as usize])
                .max()
                .unwrap_or(0);
            cur = next;
        }
        self.allocated_bytes = self.allocated_bytes.saturating_sub(removed_bytes);
        if permanent && let Some(used) = &mut self.volume_used_bytes {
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

/// Owned NT directory handle shared read-only as `OBJECT_ATTRIBUTES.RootDirectory` by its direct
/// child directories, closed automatically once the last child has been opened.
struct DirHandle(HANDLE);

// SAFETY: Once `NtQueryDirectoryFile` completes on this handle, it is only used read-only as a
// `RootDirectory` anchor for relative `NtOpenFile` calls, which is thread-safe in the NT kernel.
unsafe impl Send for DirHandle {}
unsafe impl Sync for DirHandle {}

impl Drop for DirHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = NtClose(self.0);
            }
        }
    }
}

fn to_nt_path_wide(cleaned: &str) -> Vec<u16> {
    let nt = if let Some(unc) = cleaned.strip_prefix(r"\\") {
        format!(r"\??\UNC\{unc}")
    } else {
        format!(r"\??\{cleaned}")
    };
    nt.encode_utf16().collect()
}

fn nt_open_directory(parent: Option<HANDLE>, name: &[u16]) -> Result<HANDLE, i32> {
    let byte_len = name.len().checked_mul(2).ok_or(STATUS_INVALID_PARAMETER)?;
    let byte_len_u16 = u16::try_from(byte_len).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let mut us = UnicodeString {
        length: byte_len_u16,
        maximum_length: byte_len_u16,
        buffer: name.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.unwrap_or(HANDLE(std::ptr::null_mut())),
        object_name: &raw mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut iosb = IoStatusBlock::default();
    let mut handle = HANDLE(std::ptr::null_mut());
    let mut open_options =
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
    if parent.is_some() {
        open_options |= FILE_OPEN_REPARSE_POINT;
    }
    let status = unsafe {
        NtOpenFile(
            &raw mut handle,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            &raw mut oa,
            &raw mut iosb,
            NT_FILE_SHARE_ALL,
            open_options,
        )
    };
    if status >= 0 {
        Ok(handle)
    } else {
        Err(status)
    }
}

/// Resolves on-disk compressed bytes for an NTFS-compressed file relative to its already-open
/// parent directory handle (zero path reconstruction, never called on normal files).
fn compressed_size_relative(parent: HANDLE, name_u16: &[u16], fallback: u64) -> u64 {
    let Ok(byte_len) = name_u16
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(())
    else {
        return fallback;
    };
    let mut us = UnicodeString {
        length: byte_len,
        maximum_length: byte_len,
        buffer: name_u16.as_ptr().cast_mut(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent,
        object_name: &raw mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut iosb = IoStatusBlock::default();
    let mut file_handle = HANDLE(std::ptr::null_mut());
    let open_status = unsafe {
        NtOpenFile(
            &raw mut file_handle,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &raw mut oa,
            &raw mut iosb,
            NT_FILE_SHARE_ALL,
            FILE_NON_DIRECTORY_FILE
                | FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_OPEN_FOR_BACKUP_INTENT
                | FILE_OPEN_REPARSE_POINT,
        )
    };
    if open_status < 0 {
        return fallback;
    }
    let mut info = FileCompressionInfo::default();
    let query_status = unsafe {
        NtQueryInformationFile(
            file_handle,
            &raw mut iosb,
            (&raw mut info).cast(),
            std::mem::size_of::<FileCompressionInfo>() as u32,
            FILE_COMPRESSION_INFORMATION,
        )
    };
    unsafe {
        let _ = NtClose(file_handle);
    }
    if query_status >= 0 && info.compressed_file_size >= 0 {
        info.compressed_file_size as u64
    } else {
        fallback
    }
}

struct PendingDir {
    id: NodeId,
    /// `Some(parent)` for a relative child name, or `None` for the full NT root path (`\??\...`).
    parent: Option<Arc<DirHandle>>,
    name_u16: Vec<u16>,
}

/// Folders still to be read and how many are being read right now.
struct DirQueue {
    state: Mutex<(Vec<PendingDir>, usize)>,
    changed: Condvar,
}

impl DirQueue {
    fn new(root_nt_wide: Vec<u16>) -> Self {
        let root = PendingDir {
            id: 0,
            parent: None,
            name_u16: root_nt_wide,
        };
        Self {
            state: Mutex::new((vec![root], 0)),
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

    /// Combines returning newly discovered subdirectories and claiming the next directory into a
    /// single mutex acquisition.
    fn exchange(&self, new_dirs: &mut Vec<PendingDir>) -> Option<PendingDir> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let added = new_dirs.len();
        st.0.append(new_dirs);
        if let Some(next) = st.0.pop() {
            // Wake peer threads when we added more work than the single item we just took.
            let wake_others = added > 1;
            drop(st);
            if wake_others {
                self.changed.notify_all();
            }
            return Some(next);
        }
        st.1 -= 1;
        if st.1 == 0 {
            drop(st);
            self.changed.notify_all();
            return None;
        }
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
    /// Where the name ends in the reader's `names` slice; it starts where the previous one ended.
    name_end: usize,
    is_dir: bool,
    kind: FileCategory,
    /// Unix seconds; 0 for a folder, whose date comes from its files.
    modified: u32,
    bytes: u64,
}

/// Compact 16-byte NTFS `FileId` record (exact for all files < 4 GiB — 99.99% of files).
#[derive(Clone, Copy)]
struct SeenFileId {
    file_id: u64,
    logical_bytes: u32,
    alloc_bytes: u32,
}

/// Rare 24-byte overflow record used only for files >= 4 GiB.
#[derive(Clone, Copy)]
struct SeenLargeFileId {
    file_id: u64,
    logical_bytes: u64,
    alloc_bytes: u64,
}

#[inline]
fn read_u32_le(slice: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        slice[offset],
        slice[offset + 1],
        slice[offset + 2],
        slice[offset + 3],
    ])
}

#[inline]
fn read_i64_le(slice: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes([
        slice[offset],
        slice[offset + 1],
        slice[offset + 2],
        slice[offset + 3],
        slice[offset + 4],
        slice[offset + 5],
        slice[offset + 6],
        slice[offset + 7],
    ])
}

/// Unix seconds of a `FILETIME`; 0, unknown, for dates before 1970 or after 2106.
fn filetime_to_unix(ticks: i64) -> u32 {
    const SECONDS_1601_TO_1970: i64 = 11_644_473_600;
    u32::try_from(ticks / 10_000_000 - SECONDS_1601_TO_1970).unwrap_or(0)
}

#[inline]
fn is_dot_utf16_bytes(name_bytes: &[u8]) -> bool {
    name_bytes == [b'.', 0] || name_bytes == [b'.', 0, b'.', 0]
}

fn push_utf16le_bytes(out: &mut String, name_bytes: &[u8]) {
    let pairs = name_bytes.as_chunks::<2>().0;
    let mut all_ascii = true;
    for &[lo, hi] in pairs {
        if hi != 0 || lo >= 0x80 {
            all_ascii = false;
            break;
        }
    }
    if all_ascii {
        out.reserve(pairs.len());
        for &[lo, _] in pairs {
            out.push(lo as char);
        }
    } else {
        out.extend(
            char::decode_utf16(pairs.iter().map(|&pair| u16::from_le_bytes(pair)))
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
        );
    }
}

/// Reads one folder at a time using `NtOpenFile` + `NtQueryDirectoryFile`, reusing its 128 KiB
/// enumeration buffer for every folder of the drive.
struct DirReader {
    children: Vec<ScannedChild>,
    names: String,
    /// Relative UTF-16 names of the subfolders, in the order they appear in `children`.
    subdirs: Vec<Vec<u16>>,
    /// Open handle of the current directory when it has subdirectories to hand to `PendingDir`.
    dir_handle: Option<Arc<DirHandle>>,
    /// 8-byte aligned 128 KiB enumeration buffer reused across all directories.
    enum_buf: Vec<u64>,
    scratch_u16: Vec<u16>,
    /// Per-worker compact 16-byte file IDs collected without lock contention for NTFS hardlink dedup.
    seen_files: Vec<SeenFileId>,
    /// Rare overflow list for files >= 4 GiB.
    seen_large: Vec<SeenLargeFileId>,
    /// Sum of allocated bytes when the filesystem does not expose `FileId` (FAT32/exFAT/SMB).
    fallback_alloc_bytes: u64,
}

impl Default for DirReader {
    fn default() -> Self {
        Self {
            children: Vec::new(),
            names: String::new(),
            subdirs: Vec::new(),
            dir_handle: None,
            enum_buf: vec![0u64; ENUM_BUF_U64S],
            scratch_u16: Vec::new(),
            seen_files: Vec::new(),
            seen_large: Vec::new(),
            fallback_alloc_bytes: 0,
        }
    }
}

impl DirReader {
    /// Fills the buffers with the content of `target`. Returns `false` when part of it is unreadable.
    fn read(
        &mut self,
        target: &PendingDir,
        use_file_id: &AtomicBool,
        cancel: &AtomicBool,
        counters: &ScanCounters,
    ) -> bool {
        self.children.clear();
        self.names.clear();
        self.subdirs.clear();
        self.dir_handle = None;

        let parent_raw = target.parent.as_ref().map(|h| h.0);
        let handle = match nt_open_directory(parent_raw, &target.name_u16) {
            Ok(h) => h,
            Err(_) => {
                counters.denied.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        let owned_handle = DirHandle(handle);

        let (mut bytes, mut files) = (0u64, 0u64);
        let (mut cloud_bytes, mut cloud_files) = (0u64, 0u64);
        let mut complete = true;
        let mut restart_scan = 1u8;
        let mut with_file_id = use_file_id.load(Ordering::Relaxed);
        let full_buf_bytes = (self.enum_buf.len() * std::mem::size_of::<u64>()) as u32;
        let mut req_bytes = ENUM_FIRST_BYTES.min(full_buf_bytes);

        loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let info_class = if with_file_id {
                FILE_ID_FULL_DIRECTORY_INFORMATION
            } else {
                FILE_FULL_DIRECTORY_INFORMATION
            };
            let mut iosb = IoStatusBlock::default();
            let status = unsafe {
                NtQueryDirectoryFile(
                    owned_handle.0,
                    HANDLE(std::ptr::null_mut()),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &raw mut iosb,
                    self.enum_buf.as_mut_ptr().cast(),
                    req_bytes,
                    info_class,
                    0,
                    std::ptr::null_mut(),
                    restart_scan,
                )
            };
            if with_file_id
                && matches!(
                    status,
                    STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED | STATUS_INVALID_PARAMETER
                )
            {
                use_file_id.store(false, Ordering::Relaxed);
                with_file_id = false;
                restart_scan = 1;
                continue;
            }
            restart_scan = 0;

            if status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE {
                break;
            }
            if status != STATUS_SUCCESS {
                complete = false;
                break;
            }
            let written = iosb.information.min(req_bytes as usize);
            // Escalate to the full 64 KiB buffer if this directory filled the initial 8 KiB chunk.
            req_bytes = full_buf_bytes;
            if written == 0 {
                break;
            }

            let name_field_offset: usize = if with_file_id { 0x50 } else { 0x44 };
            let buf_bytes: &[u8] = unsafe {
                std::slice::from_raw_parts(self.enum_buf.as_ptr().cast::<u8>(), written)
            };

            let mut offset = 0usize;
            let mut ticks = 0u32;
            loop {
                ticks = ticks.wrapping_add(1);
                if ticks.is_multiple_of(256) && cancel.load(Ordering::Relaxed) {
                    break;
                }
                if offset + name_field_offset > written {
                    break;
                }
                let next_offset = read_u32_le(buf_bytes, offset) as usize;
                let last_write = read_i64_le(buf_bytes, offset + 0x18);
                let end_of_file = read_i64_le(buf_bytes, offset + 0x28);
                let alloc_size = read_i64_le(buf_bytes, offset + 0x30);
                let attrs = read_u32_le(buf_bytes, offset + 0x38);
                let name_len_bytes = read_u32_le(buf_bytes, offset + 0x3C) as usize;
                let ea_size = read_u32_le(buf_bytes, offset + 0x40);
                let file_id = if with_file_id {
                    read_i64_le(buf_bytes, offset + 0x48) as u64
                } else {
                    0
                };

                let name_start_byte = offset + name_field_offset;
                let name_end_byte = name_start_byte.saturating_add(name_len_bytes);
                if name_end_byte <= written && name_len_bytes >= 2 && name_len_bytes.is_multiple_of(2)
                {
                    let name_bytes = &buf_bytes[name_start_byte..name_end_byte];
                    let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
                    let tag = if is_reparse { ea_size } else { 0 };
                    let is_link = is_reparse && !cleanup::is_cloud_reparse_tag(tag);
                    if !is_link && !is_dot_utf16_bytes(name_bytes) {
                        let name_start_str = self.names.len();
                        push_utf16le_bytes(&mut self.names, name_bytes);
                        let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
                        let mut child = ScannedChild {
                            name_end: self.names.len(),
                            is_dir,
                            kind: FileCategory::Other,
                            modified: if is_dir { 0 } else { filetime_to_unix(last_write) },
                            bytes: 0,
                        };
                        if is_dir {
                            let pairs = name_bytes.as_chunks::<2>().0;
                            let mut sub_u16 = Vec::with_capacity(pairs.len());
                            for &pair in pairs {
                                sub_u16.push(u16::from_le_bytes(pair));
                            }
                            self.subdirs.push(sub_u16);
                        } else {
                            let logical = end_of_file.max(0) as u64;
                            let alloc = alloc_size.max(0) as u64;
                            files += 1;
                            child.kind = classify_file(&self.names[name_start_str..]);
                            if sizes::is_cloud_only_placeholder(attrs, tag) {
                                // Listed with zero bytes: it exists but takes no space on this drive.
                                cloud_files += 1;
                                cloud_bytes = cloud_bytes.saturating_add(logical);
                            } else {
                                let disk_alloc = if attrs & FILE_ATTRIBUTE_COMPRESSED.0 != 0 {
                                    let pairs = name_bytes.as_chunks::<2>().0;
                                    self.scratch_u16.clear();
                                    self.scratch_u16.reserve(pairs.len());
                                    for &pair in pairs {
                                        self.scratch_u16.push(u16::from_le_bytes(pair));
                                    }
                                    let comp = compressed_size_relative(
                                        owned_handle.0,
                                        &self.scratch_u16,
                                        logical,
                                    );
                                    child.bytes = comp;
                                    comp
                                } else if attrs & FILE_ATTRIBUTE_SPARSE_FILE.0 != 0 {
                                    let sparse = alloc.min(logical);
                                    child.bytes = sparse;
                                    sparse
                                } else {
                                    child.bytes = logical;
                                    alloc
                                };
                                bytes = bytes.saturating_add(child.bytes);
                                if file_id != 0 {
                                    if child.bytes > 0 || disk_alloc > 0 {
                                        if child.bytes <= u64::from(u32::MAX)
                                            && disk_alloc <= u64::from(u32::MAX)
                                        {
                                            self.seen_files.push(SeenFileId {
                                                file_id,
                                                logical_bytes: child.bytes as u32,
                                                alloc_bytes: disk_alloc as u32,
                                            });
                                        } else {
                                            self.seen_large.push(SeenLargeFileId {
                                                file_id,
                                                logical_bytes: child.bytes,
                                                alloc_bytes: disk_alloc,
                                            });
                                        }
                                    }
                                } else {
                                    self.fallback_alloc_bytes =
                                        self.fallback_alloc_bytes.saturating_add(disk_alloc);
                                }
                            }
                        }
                        self.children.push(child);
                    }
                }

                if next_offset == 0 {
                    break;
                }
                let next_pos = offset.saturating_add(next_offset);
                if next_pos <= offset || next_pos >= written {
                    break;
                }
                offset = next_pos;
            }
        }

        // Only keep the directory handle open when children need it for relative opens.
        if !self.subdirs.is_empty() && !cancel.load(Ordering::Relaxed) {
            self.dir_handle = Some(Arc::new(owned_handle));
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

/// Thread-local batch of leaf directories (directories with zero subdirectories) flushed to
/// `ScanArena` in a single lock acquisition to cut mutex contention by ~65%.
#[derive(Default)]
struct LeafBatch {
    entries: Vec<(NodeId, usize, usize, bool)>,
    children: Vec<ScannedChild>,
    names: String,
}

impl LeafBatch {
    fn push(&mut self, dir_id: NodeId, reader: &mut DirReader, complete: bool) {
        let name_shift = self.names.len();
        self.names.push_str(&reader.names);
        for child in reader.children.drain(..) {
            self.children.push(ScannedChild {
                name_end: child.name_end + name_shift,
                ..child
            });
        }
        self.entries
            .push((dir_id, self.children.len(), self.names.len(), complete));
    }

    fn flush_into(&mut self, arena: &mut ScanArena) {
        if self.entries.is_empty() {
            return;
        }
        let mut child_start = 0usize;
        let mut name_start = 0usize;
        for &(dir_id, child_end, name_end, complete) in &self.entries {
            arena.add_slice(
                dir_id,
                &self.children[child_start..child_end],
                &self.names[name_start..name_end],
                name_start,
                complete,
                None,
                None,
                None,
            );
            child_start = child_end;
            name_start = name_end;
        }
        self.entries.clear();
        self.children.clear();
        self.names.clear();
    }
}

struct ScanArena {
    nodes: Vec<DiskNode>,
    names: String,
    /// One per node.
    modified: Vec<u32>,
}

impl ScanArena {
    /// Adds children of `dir_id` in one contiguous block so `children[i] == i + 1` holds until
    /// the final sorting pass.
    #[allow(clippy::too_many_arguments)]
    fn add_slice(
        &mut self,
        dir_id: NodeId,
        children: &[ScannedChild],
        names_chunk: &str,
        names_offset: usize,
        complete: bool,
        dir_handle: Option<Arc<DirHandle>>,
        subdirs: Option<&mut Vec<Vec<u16>>>,
        pending: Option<&mut Vec<PendingDir>>,
    ) {
        let base = self.nodes.len();
        // Ids and name positions are `u32`. A folder that does not fit stays out as a whole.
        let fits = NodeId::try_from(base + children.len()).is_ok_and(|end| end < NO_PARENT)
            && u32::try_from(self.names.len() + names_chunk.len()).is_ok();
        if !complete || !fits {
            self.nodes[dir_id as usize].set_partial(true);
        }
        if !fits || children.is_empty() {
            if let Some(subs) = subdirs {
                subs.clear();
            }
            return;
        }
        let names_base = self.names.len();
        self.names.push_str(names_chunk);
        self.nodes[dir_id as usize].first_child = (base - 1) as u32;
        self.nodes[dir_id as usize].child_count = children.len() as u32;
        let mut name_start = names_base;
        let mut sub_iter = subdirs.map(|s| s.drain(..));
        let mut pending = pending;
        for child in children {
            if child.is_dir
                && let Some(sub_name) = sub_iter.as_mut().and_then(Iterator::next)
                && let Some(pend) = pending.as_deref_mut()
                && let Some(parent_handle) = &dir_handle
            {
                pend.push(PendingDir {
                    id: self.nodes.len() as NodeId,
                    parent: Some(Arc::clone(parent_handle)),
                    name_u16: sub_name,
                });
            }
            self.nodes.push(DiskNode::new(
                child.bytes,
                dir_id,
                name_start as u32,
                child.is_dir,
                child.kind,
            ));
            self.modified.push(child.modified);
            name_start = names_base + (child.name_end - names_offset);
        }
    }

    fn add(
        &mut self,
        dir_id: NodeId,
        reader: &mut DirReader,
        complete: bool,
        pending: &mut Vec<PendingDir>,
    ) {
        let dir_handle = reader.dir_handle.take();
        self.add_slice(
            dir_id,
            &reader.children,
            &reader.names,
            0,
            complete,
            dir_handle,
            Some(&mut reader.subdirs),
            Some(pending),
        );
    }
}

/// Zero-copy k-way merge of per-worker sorted `FileId` runs to compute physical allocated bytes
/// and hardlink-shared bytes without concatenating into a second giant buffer.
fn summarize_sorted_file_ids(
    worker_compact: Vec<Vec<SeenFileId>>,
    worker_large: Vec<Vec<SeenLargeFileId>>,
    fallback_alloc: u64,
) -> (u64, u64) {
    let mut allocated = fallback_alloc;
    let mut hardlink_saved = 0u64;

    // 1. K-way merge of compact 16-byte records (< 4 GiB) + large 24-byte records (>= 4 GiB).
    let mut compact_iters: Vec<std::vec::IntoIter<SeenFileId>> = worker_compact
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(Vec::into_iter)
        .collect();
    let mut large_iters: Vec<std::vec::IntoIter<SeenLargeFileId>> = worker_large
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(Vec::into_iter)
        .collect();

    #[derive(Eq, PartialEq)]
    struct MergeItem {
        file_id: u64,
        is_large: bool,
        iter_idx: usize,
        logical: u64,
        alloc: u64,
    }
    impl Ord for MergeItem {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            other
                .file_id
                .cmp(&self.file_id)
                .then_with(|| self.iter_idx.cmp(&other.iter_idx))
        }
    }
    impl PartialOrd for MergeItem {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    let mut heap: BinaryHeap<MergeItem> =
        BinaryHeap::with_capacity(compact_iters.len() + large_iters.len());
    for (idx, it) in compact_iters.iter_mut().enumerate() {
        if let Some(e) = it.next() {
            heap.push(MergeItem {
                file_id: e.file_id,
                is_large: false,
                iter_idx: idx,
                logical: u64::from(e.logical_bytes),
                alloc: u64::from(e.alloc_bytes),
            });
        }
    }
    for (idx, it) in large_iters.iter_mut().enumerate() {
        if let Some(e) = it.next() {
            heap.push(MergeItem {
                file_id: e.file_id,
                is_large: true,
                iter_idx: idx,
                logical: e.logical_bytes,
                alloc: e.alloc_bytes,
            });
        }
    }

    let mut last_id = 0u64;
    let mut first = true;
    while let Some(item) = heap.pop() {
        if !first && item.file_id == last_id {
            hardlink_saved = hardlink_saved.saturating_add(item.logical);
        } else {
            allocated = allocated.saturating_add(item.alloc);
            last_id = item.file_id;
            first = false;
        }
        if item.is_large {
            if let Some(next) = large_iters[item.iter_idx].next() {
                heap.push(MergeItem {
                    file_id: next.file_id,
                    is_large: true,
                    iter_idx: item.iter_idx,
                    logical: next.logical_bytes,
                    alloc: next.alloc_bytes,
                });
            }
        } else if let Some(next) = compact_iters[item.iter_idx].next() {
            heap.push(MergeItem {
                file_id: next.file_id,
                is_large: false,
                iter_idx: item.iter_idx,
                logical: u64::from(next.logical_bytes),
                alloc: u64::from(next.alloc_bytes),
            });
        }
    }

    (allocated, hardlink_saved)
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
#[cfg(test)]
pub fn scan_disk(
    root: &Path,
    gentle: &AtomicBool,
    cancel: &AtomicBool,
    progress: impl Fn(DiskScanProgress),
) -> Result<DiskTree, String> {
    scan_disk_with_hint(root, None, gentle, cancel, progress)
}

/// Like [`scan_disk`], optionally pre-sizing `ScanArena` with `(nodes, names_bytes)` hints from a
/// previous saved map to avoid repeated arena reallocations during a rescan.
pub fn scan_disk_with_hint(
    root: &Path,
    capacity_hint: Option<(usize, usize)>,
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

    let queue = DirQueue::new(to_nt_path_wide(&cleaned));
    let counters = ScanCounters::default();
    let use_file_id = AtomicBool::new(true);
    let arena = Mutex::new(if let Some((nodes_cap, names_cap)) = capacity_hint {
        let mut nodes = Vec::with_capacity(nodes_cap.max(1));
        nodes.push(DiskNode::new(0, NO_PARENT, 0, true, FileCategory::Other));
        let mut names = String::with_capacity(names_cap.max(root_name.len()));
        names.push_str(&root_name);
        let mut modified = Vec::with_capacity(nodes_cap.max(1));
        modified.push(0);
        ScanArena { nodes, names, modified }
    } else {
        ScanArena {
            nodes: vec![DiskNode::new(0, NO_PARENT, 0, true, FileCategory::Other)],
            names: root_name,
            modified: vec![0],
        }
    });

    let (few, all) = worker_counts(drive_has_seek_penalty(&root_path));
    let mut worker_compact: Vec<Vec<SeenFileId>> = Vec::with_capacity(all);
    let mut worker_large: Vec<Vec<SeenLargeFileId>> = Vec::with_capacity(all);
    let mut fallback_alloc_total = 0u64;

    let work = |idx: usize| -> (Vec<SeenFileId>, Vec<SeenLargeFileId>, u64) {
        audit::use_background_priority();
        while idx >= few && gentle.load(Ordering::Relaxed) {
            if queue.ended() {
                return (Vec::new(), Vec::new(), 0);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut reader = DirReader::default();
        let mut leaf_batch = LeafBatch::default();
        let mut pending = Vec::new();
        let mut current = queue.pop();
        while let Some(dir) = current {
            if !cancel.load(Ordering::Relaxed) {
                let dir_id = dir.id;
                let complete = reader.read(&dir, &use_file_id, cancel, &counters);
                drop(dir);
                if reader.subdirs.is_empty() {
                    leaf_batch.push(dir_id, &mut reader, complete);
                    if leaf_batch.entries.len() >= LEAF_BATCH_LIMIT {
                        let mut arena = arena.lock().unwrap_or_else(|e| e.into_inner());
                        leaf_batch.flush_into(&mut arena);
                    }
                } else {
                    let mut arena = arena.lock().unwrap_or_else(|e| e.into_inner());
                    leaf_batch.flush_into(&mut arena);
                    arena.add(dir_id, &mut reader, complete, &mut pending);
                }
            }
            // Fast path: single-subdir chains stay on this worker with zero queue lock contention.
            current = if pending.len() == 1 {
                pending.pop()
            } else {
                queue.exchange(&mut pending)
            };
        }
        if !leaf_batch.entries.is_empty() {
            let mut arena = arena.lock().unwrap_or_else(|e| e.into_inner());
            leaf_batch.flush_into(&mut arena);
        }
        // Sort each worker's FileIds in parallel and release excess Vec capacity before returning.
        reader.seen_files.shrink_to_fit();
        reader.seen_files.sort_unstable_by_key(|e| e.file_id);
        reader.seen_large.sort_unstable_by_key(|e| e.file_id);
        (reader.seen_files, reader.seen_large, reader.fallback_alloc_bytes)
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
        for handle in handles {
            if let Ok((compact, large, fallback_alloc)) = handle.join() {
                worker_compact.push(compact);
                worker_large.push(large);
                fallback_alloc_total = fallback_alloc_total.saturating_add(fallback_alloc);
            }
        }
    });

    if cancel.load(Ordering::Relaxed) {
        return Err("Análise de disco cancelada.".into());
    }

    let (allocated_bytes, hardlink_saved_bytes) =
        summarize_sorted_file_ids(worker_compact, worker_large, fallback_alloc_total);

    let ScanArena {
        mut nodes,
        mut names,
        mut modified,
    } = arena.into_inner().unwrap_or_else(|e| e.into_inner());
    aggregate(&mut nodes, &mut modified);
    nodes.shrink_to_fit();
    names.shrink_to_fit();
    modified.shrink_to_fit();
    let children: Vec<NodeId> = (1..nodes.len() as u32).collect();

    let mut tree = DiskTree {
        root_path,
        nodes,
        children,
        names,
        modified,
        volume_used_bytes: vol_space.map(|(_, u)| u),
        allocated_bytes,
        hardlink_saved_bytes,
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
fn aggregate(nodes: &mut [DiskNode], modified: &mut [u32]) {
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
        modified[parent_id as usize] = modified[parent_id as usize].max(modified[id]);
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

// ===========================================================================
// Safe User-Focused Duplicate Finder (Hardware BCrypt SHA-256 + NTFS Hardlink Dedup)
// ===========================================================================

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        ph_algorithm: *mut *mut c_void,
        psz_alg_id: *const u16,
        psz_implementation: *const u16,
        dw_flags: u32,
    ) -> i32;
    fn BCryptGetProperty(
        h_object: *mut c_void,
        psz_property: *const u16,
        pb_output: *mut u8,
        cb_output: u32,
        pcb_result: *mut u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptCreateHash(
        h_algorithm: *mut c_void,
        ph_hash: *mut *mut c_void,
        pb_hash_object: *mut u8,
        cb_hash_object: u32,
        pb_secret: *const u8,
        cb_secret: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptHashData(
        h_hash: *mut c_void,
        pb_input: *const u8,
        cb_input: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptFinishHash(
        h_hash: *mut c_void,
        pb_output: *mut u8,
        cb_output: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptDestroyHash(h_hash: *mut c_void) -> i32;
}

struct BcryptSha256Alg {
    handle: usize,
    object_len: usize,
}

fn bcrypt_sha256_alg() -> Option<&'static BcryptSha256Alg> {
    static ALG: std::sync::OnceLock<Option<BcryptSha256Alg>> = std::sync::OnceLock::new();
    ALG.get_or_init(|| {
        let alg_id: Vec<u16> = "SHA256\0".encode_utf16().collect();
        let prop_name: Vec<u16> = "ObjectLength\0".encode_utf16().collect();
        let mut h_alg: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            BCryptOpenAlgorithmProvider(&mut h_alg, alg_id.as_ptr(), std::ptr::null(), 0)
        };
        if status != 0 || h_alg.is_null() {
            return None;
        }
        let mut obj_len = 0u32;
        let mut written = 0u32;
        let prop_status = unsafe {
            BCryptGetProperty(
                h_alg,
                prop_name.as_ptr(),
                (&mut obj_len as *mut u32).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
                &mut written,
                0,
            )
        };
        if prop_status != 0 || obj_len == 0 {
            return None;
        }
        Some(BcryptSha256Alg {
            handle: h_alg as usize,
            object_len: obj_len as usize,
        })
    })
    .as_ref()
}

struct BcryptHasher {
    hash_handle: *mut c_void,
    _hash_obj: Vec<u8>,
}

impl BcryptHasher {
    fn new() -> Option<Self> {
        let alg = bcrypt_sha256_alg()?;
        let mut hash_obj = vec![0u8; alg.object_len];
        let mut h_hash: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            BCryptCreateHash(
                alg.handle as *mut c_void,
                &mut h_hash,
                hash_obj.as_mut_ptr(),
                hash_obj.len() as u32,
                std::ptr::null(),
                0,
                0,
            )
        };
        if status != 0 || h_hash.is_null() {
            return None;
        }
        Some(Self {
            hash_handle: h_hash,
            _hash_obj: hash_obj,
        })
    }

    fn update(&mut self, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let status = unsafe {
            BCryptHashData(
                self.hash_handle,
                data.as_ptr(),
                data.len().min(u32::MAX as usize) as u32,
                0,
            )
        };
        status == 0
    }

    fn finish(self) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        let status = unsafe { BCryptFinishHash(self.hash_handle, out.as_mut_ptr(), 32, 0) };
        (status == 0).then_some(out)
    }
}

impl Drop for BcryptHasher {
    fn drop(&mut self) {
        if !self.hash_handle.is_null() {
            unsafe {
                BCryptDestroyHash(self.hash_handle);
            }
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 fallback (used when BCrypt is unavailable and for verification).
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let (chunks, rest) = data.as_chunks::<64>();
        for chunk in chunks {
            Self::compress(&mut self.state, chunk);
        }
        if !rest.is_empty() {
            self.buf[..rest.len()].copy_from_slice(rest);
            self.buf_len = rest.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[cfg(test)]
    fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

fn hex_digest_prefix(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for &b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplicateScope {
    /// Safe default: only recognizable user content (media, documents, archives, and installers in
    /// Downloads/Desktop), strictly excluding AppData, `.dot` folders, dev/build trees, and binaries.
    PersonalFiles,
    /// Opt-in advanced mode: includes technical/AppData folders (still excluding Windows & installed apps).
    IncludeTechnical,
}

#[derive(Clone, Debug)]
pub struct DuplicateGroup {
    pub size: u64,
    pub reclaimable_bytes: u64,
    pub hash_prefix: String,
    pub files: Vec<(NodeId, PathBuf)>,
}

#[derive(Clone, Debug)]
pub struct DuplicateReport {
    pub roots: Vec<PathBuf>,
    pub min_bytes: u64,
    pub scope: DuplicateScope,
    pub groups: Vec<DuplicateGroup>,
    pub total_reclaimable_bytes: u64,
    pub hardlinks_skipped: usize,
    pub technical_skipped: usize,
    pub elapsed_ms: u64,
}

impl DuplicateReport {
    /// Removes deleted file paths and any files inside deleted directories, recomputing
    /// reclaimable totals and dropping singleton groups.
    pub fn remove_paths(&mut self, removed_files: &HashSet<String>, removed_dirs: &[String]) {
        if removed_files.is_empty() && removed_dirs.is_empty() {
            return;
        }
        for group in &mut self.groups {
            group.files.retain(|(_, p)| {
                let cleaned = audit::clean_path_str(&p.to_string_lossy());
                let lower = cleaned.to_lowercase();
                !removed_files.contains(&lower)
                    && !removed_dirs.iter().any(|dir| audit::inside(&cleaned, dir))
            });
            group.reclaimable_bytes = group
                .size
                .saturating_mul(group.files.len().saturating_sub(1) as u64);
        }
        self.groups.retain(|g| g.files.len() >= 2);
        self.total_reclaimable_bytes = self.groups.iter().map(|g| g.reclaimable_bytes).sum();
    }
}

fn has_duplicate_copy_suffix(stem_lower: &str) -> bool {
    if [
        " - copy",
        " - cópia",
        " - copia",
        "_copy",
        "-copy",
        "_cópia",
        "-cópia",
        "_copia",
        "-copia",
    ]
    .iter()
    .any(|suffix| stem_lower.ends_with(suffix))
    {
        return true;
    }
    let Some(before_close) = stem_lower.strip_suffix(')') else {
        return false;
    };
    let Some((prefix, num)) = before_close.rsplit_once(" (") else {
        return false;
    };
    !prefix.is_empty()
        && !num.starts_with('0')
        && (1..=2).contains(&num.len())
        && num.bytes().all(|b| b.is_ascii_digit())
}

fn duplicate_keep_score(path: &Path) -> (u8, usize, usize, String) {
    let mut has_transient = false;
    let mut has_backup = false;
    if let Some(parent) = path.parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                let lower = seg.to_string_lossy().to_lowercase();
                if matches!(
                    lower.as_str(),
                    "downloads"
                        | "temp"
                        | "tmp"
                        | "desktop"
                        | "área de trabalho"
                        | "recent"
                        | "cache"
                        | "caches"
                ) {
                    has_transient = true;
                }
                if matches!(
                    lower.as_str(),
                    "backup"
                        | "backups"
                        | "old"
                        | "antigo"
                        | "antigos"
                        | "copy"
                        | "copia"
                        | "cópia"
                ) {
                    has_backup = true;
                }
            }
        }
    }

    let has_copy_suffix = path
        .file_stem()
        .is_some_and(|stem| has_duplicate_copy_suffix(&stem.to_string_lossy().to_lowercase()));

    let mut penalty = 0u8;
    if has_transient {
        penalty += 4;
    }
    if has_backup {
        penalty += 3;
    }
    if has_copy_suffix {
        penalty += 3;
    }

    let depth = path.components().count();
    let len = path.as_os_str().len();
    let lower = path.to_string_lossy().to_lowercase();
    (penalty, depth, len, lower)
}

/// Returns the deterministic index of the copy most worth keeping in a duplicate group.
/// Prefers permanent user locations over transient/staging or backup folders and avoids
/// copy-suffixed filenames (`" (1)"`, `" - Cópia"`, etc.), breaking ties by shallower
/// depth, shorter path length, and lexicographical order.
pub fn recommended_keep_index<T>(files: &[(T, PathBuf)]) -> usize {
    if files.len() <= 1 {
        return 0;
    }
    let mut best_idx = 0;
    let mut best_score = duplicate_keep_score(&files[0].1);
    for (idx, (_, path)) in files.iter().enumerate().skip(1) {
        let score = duplicate_keep_score(path);
        if score < best_score {
            best_score = score;
            best_idx = idx;
        }
    }
    best_idx
}

/// Returns true only for personal user files (media, documents, archives, or installers inside
/// Downloads/Desktop) outside AppData, hidden `.dot` dirs, dev/build trees, and game libraries.
/// Checks technical directory segments relative to `scan_root` so choosing a specific subfolder
/// via "Escolher pasta..." still inspects that folder while drive scans block AppData/Temp/etc.
pub fn is_safe_personal_duplicate_path(path: &Path, scan_root: &Path) -> bool {
    let cleaned_full = audit::clean_path_str(&path.to_string_lossy()).to_lowercase();
    let cleaned_root = audit::clean_path_str(&scan_root.to_string_lossy())
        .to_lowercase()
        .trim_end_matches('\\')
        .to_owned();
    let rel = cleaned_full
        .strip_prefix(&cleaned_root)
        .map(|s| s.trim_start_matches('\\'))
        .unwrap_or(cleaned_full.as_str());
    let parts: Vec<&str> = rel.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    let dir_parts = if parts.len() > 1 {
        &parts[..parts.len() - 1]
    } else {
        &[][..]
    };
    let in_downloads_or_desktop = cleaned_full.contains(r"\downloads\")
        || cleaned_full.contains(r"\desktop\")
        || cleaned_full.contains(r"\área de trabalho\");

    for &seg in dir_parts {
        if seg.starts_with('.') || seg.starts_with('$') {
            return false;
        }
        if matches!(
            seg,
            "appdata"
                | "programdata"
                | "program files"
                | "program files (x86)"
                | "windows"
                | "windowsapps"
                | "steamlibrary"
                | "steamapps"
                | "xboxgames"
                | "epic games"
                | "riot games"
                | "ubisoft"
                | "gog galaxy"
                | "node_modules"
                | "target"
                | "build"
                | "dist"
                | "out"
                | "obj"
                | "deps"
                | "bin"
                | "lib"
                | "libs"
                | "include"
                | "cache"
                | "caches"
                | "temp"
                | "tmp"
                | "logs"
                | "packagecache"
                | "third_party"
                | "vendor"
                | "venv"
                | "__pycache__"
                | "site-packages"
                | "plugins"
                | "extensions"
                | "runtime"
                | "signedbin"
                | "staging"
                | "pending"
                | "updater"
                | "shadercache"
                | "shaders"
        ) || seg.ends_with("-updater")
            || seg.contains("cache")
        {
            return false;
        }
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if matches!(ext.as_str(), "exe" | "msi" | "msix") {
        return in_downloads_or_desktop;
    }

    matches!(
        ext.as_str(),
        // Images & design
        "jpg" | "jpeg" | "png" | "webp" | "gif" | "bmp" | "heic" | "heif" | "tif" | "tiff"
            | "raw" | "cr2" | "nef" | "arw" | "dng" | "svg" | "psd" | "ai" | "xcf"
            // Video
            | "mp4" | "mkv" | "mov" | "avi" | "wmv" | "webm" | "m4v" | "flv" | "ts" | "mts"
            | "3gp"
            // Audio
            | "mp3" | "flac" | "wav" | "m4a" | "aac" | "ogg" | "opus" | "wma" | "aiff"
            // Documents & books & 3D
            | "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp"
            | "rtf" | "epub" | "mobi" | "cbr" | "cbz" | "txt" | "md" | "csv" | "blend"
            | "fbx" | "stl"
            // Archives & disk images
            | "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "iso" | "img"
    )
}

#[derive(Clone, Copy, Debug)]
struct NtfsFileIdentity {
    volume_serial: u32,
    file_index: u64,
    logical_size: u64,
    unsafe_reparse_or_cloud: bool,
}

fn ntfs_file_identity(path: &Path) -> Option<NtfsFileIdentity> {
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    let cleaned = audit::clean_path_str(&path.to_string_lossy());
    let mut wide = sizes::to_extended_wide(&cleaned);
    wide.push(0);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    if handle.is_invalid() {
        return None;
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info).is_ok() };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !ok {
        return None;
    }
    let attrs = info.dwFileAttributes;
    let is_cloud_placeholder = (attrs
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        != 0;
    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
    let unsafe_reparse = is_cloud_placeholder
        || (is_reparse && cleanup::is_unsafe_reparse(path, attrs));
    let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    let logical_size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Some(NtfsFileIdentity {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
        logical_size,
        unsafe_reparse_or_cloud: unsafe_reparse,
    })
}

fn partial_file_hash(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 4096];
    let n = file.read(&mut buf)?;
    hasher.update(&buf[..n]);
    if size > 12_288 {
        let mid_start = (size / 2).saturating_sub(2048);
        file.seek(SeekFrom::Start(mid_start))?;
        let mid = file.read(&mut buf)?;
        hasher.update(&buf[..mid]);
    }
    if size > 4096 {
        let tail_start = size.saturating_sub(4096);
        file.seek(SeekFrom::Start(tail_start))?;
        let m = file.read(&mut buf)?;
        hasher.update(&buf[..m]);
    }
    Ok(hasher.finalize())
}

fn full_file_sha256(path: &Path, cancel: &AtomicBool) -> std::io::Result<Option<([u8; 32], u64)>> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut total_read = 0u64;
    if let Some(mut hw) = BcryptHasher::new() {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n as u64);
            if !hw.update(&buf[..n]) {
                return Err(std::io::Error::other("BCryptHashData failed"));
            }
        }
        return Ok(hw.finish().map(|d| (d, total_read)));
    }
    let mut hasher = Sha256::new();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok(Some((hasher.finalize(), total_read)))
}

/// Finds exact byte-identical duplicate files (`>= min_bytes`) inside a single scanned [`DiskTree`].
#[cfg(test)]
pub fn find_duplicates(
    tree: &DiskTree,
    min_bytes: u64,
    scope: DuplicateScope,
    installed_roots: &[String],
    cancel: &AtomicBool,
    on_progress: impl FnMut(usize, usize) + Send,
) -> Result<DuplicateReport, String> {
    find_duplicates_across(&[tree], min_bytes, scope, installed_roots, cancel, on_progress)
}

/// Finds exact byte-identical duplicate files (`>= min_bytes`) across one or more scanned [`DiskTree`]s.
/// Deduplicates overlapping roots, skips NTFS hardlinks via `(volume_serial, file_index)`, and runs
/// 3-point pre-hash + hardware BCrypt SHA-256 verification in parallel.
pub fn find_duplicates_across(
    trees: &[&DiskTree],
    min_bytes: u64,
    scope: DuplicateScope,
    installed_roots: &[String],
    cancel: &AtomicBool,
    on_progress: impl FnMut(usize, usize) + Send,
) -> Result<DuplicateReport, String> {
    let targets: Vec<(&DiskTree, NodeId)> = trees.iter().map(|&t| (t, 0)).collect();
    find_duplicates_in(&targets, min_bytes, scope, installed_roots, cancel, on_progress)
}

/// Finds exact byte-identical duplicate files (`>= min_bytes`) inside one or more `(DiskTree, NodeId)`
/// subtrees, allowing subfolder duplicate queries to reuse a fresh parent drive map.
pub fn find_duplicates_in(
    targets: &[(&DiskTree, NodeId)],
    min_bytes: u64,
    scope: DuplicateScope,
    installed_roots: &[String],
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(usize, usize) + Send,
) -> Result<DuplicateReport, String> {
    let started = Instant::now();
    let check_cancel = || -> Result<(), String> {
        if cancel.load(Ordering::Relaxed) {
            Err("Busca de duplicados cancelada.".to_owned())
        } else {
            Ok(())
        }
    };

    // Resolve each target's concrete root path in original input order.
    let target_root_paths: Vec<PathBuf> = targets
        .iter()
        .map(|&(tree, root_id)| tree.full_path(root_id))
        .collect();

    // Order targets deepest-root-first so overlapping roots (e.g. `C:\` + `C:\Users\me\AppData\Custom`)
    // evaluate `is_safe_personal_duplicate_path` relative to the more specific custom root first.
    let mut ordered_targets: Vec<usize> = (0..targets.len()).collect();
    ordered_targets.sort_by_key(|&i| Reverse(target_root_paths[i].as_os_str().len()));

    // Stage 1: Group attached files >= min_bytes across all selected targets by exact byte size.
    let mut by_size: HashMap<u64, Vec<(usize, NodeId)>> = HashMap::new();
    for &target_idx in &ordered_targets {
        let (tree, root_id) = targets[target_idx];
        if root_id == 0 {
            for nid in 1..tree.nodes.len() as u32 {
                let node = &tree.nodes[nid as usize];
                if node.is_dir() || node.bytes < min_bytes || !tree.is_attached(nid) {
                    continue;
                }
                by_size.entry(node.bytes).or_default().push((target_idx, nid));
            }
        } else if tree.is_attached(root_id) {
            let mut stack = vec![root_id];
            while let Some(nid) = stack.pop() {
                let Some(node) = tree.node(nid) else {
                    continue;
                };
                if node.bytes < min_bytes {
                    continue;
                }
                if node.is_dir() {
                    stack.extend_from_slice(tree.children_of(nid));
                } else {
                    by_size.entry(node.bytes).or_default().push((target_idx, nid));
                }
            }
        }
        check_cancel()?;
    }

    // Filter candidate paths cheaply before opening any file handles.
    let norm_installed: Vec<String> = installed_roots
        .iter()
        .map(|r| {
            audit::clean_path_str(r)
                .to_lowercase()
                .trim_end_matches('\\')
                .to_owned()
        })
        .filter(|r| !r.is_empty())
        .collect();

    let mut raw_buckets: Vec<(u64, Vec<(NodeId, PathBuf)>)> = Vec::new();
    let mut technical_skipped = 0usize;
    for (size, entries) in by_size {
        if entries.len() < 2 {
            continue;
        }
        let mut filtered = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        for (target_idx, nid) in entries {
            let (tree, _) = targets[target_idx];
            let path = tree.full_path(nid);
            let path_str = path.to_string_lossy();
            let lower = audit::clean_path_str(&path_str).to_lowercase();
            // Avoid counting the exact same file twice if overlapping roots (e.g. C:\ and C:\Downloads) are selected.
            if !seen_paths.insert(lower.clone()) {
                continue;
            }
            if cleanup::protected_reason(&path_str, false).is_some() {
                continue;
            }
            if scope == DuplicateScope::PersonalFiles
                && !is_safe_personal_duplicate_path(&path, &target_root_paths[target_idx])
            {
                technical_skipped += 1;
                continue;
            }
            if norm_installed.iter().any(|root| {
                lower
                    .strip_prefix(root.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
            }) {
                continue;
            }
            filtered.push((nid, path));
        }
        if filtered.len() >= 2 {
            raw_buckets.push((size, filtered));
        }
    }
    check_cancel()?;

    // Stage 2 + 3 (Parallel across workers): NTFS hardlink dedup + 3-point 12 KB pre-hash.
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 8);

    type DupBucket = (u64, Vec<(NodeId, PathBuf)>);
    let bucket_idx = AtomicUsize::new(0);
    let hardlinks_skipped = AtomicUsize::new(0);
    let partial_out: Mutex<Vec<DupBucket>> = Mutex::new(Vec::new());

    let p_workers = workers.min(raw_buckets.len().max(1));
    std::thread::scope(|scope_guard| {
        for _ in 0..p_workers {
            scope_guard.spawn(|| {
                let mut local_out = Vec::new();
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = bucket_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((_, candidates)) = raw_buckets.get(idx) else {
                        break;
                    };
                    let mut seen_inodes: HashSet<(u32, u64)> = HashSet::new();
                    let mut distinct: Vec<(u64, NodeId, PathBuf)> = Vec::new();
                    for (nid, path) in candidates {
                        // Fail-closed: skip files whose NTFS identity/reparse status cannot be verified.
                        let Some(ident) = ntfs_file_identity(path) else {
                            continue;
                        };
                        if ident.unsafe_reparse_or_cloud || ident.logical_size < min_bytes {
                            continue;
                        }
                        // Same file reached by two paths (hardlink, junction, mount point or subst):
                        // it is one copy, never a duplicate of itself.
                        if !seen_inodes.insert((ident.volume_serial, ident.file_index)) {
                            hardlinks_skipped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        distinct.push((ident.logical_size, *nid, path.clone()));
                    }
                    if distinct.len() < 2 {
                        continue;
                    }
                    // Group by verified logical byte size + 3-point partial hash (safe for NTFS-compressed files).
                    type PartialGroupMap = HashMap<(u64, [u8; 32]), Vec<(NodeId, PathBuf)>>;
                    let mut by_partial: PartialGroupMap = HashMap::new();
                    for (logical_size, nid, path) in distinct {
                        if let Ok(h) = partial_file_hash(&path, logical_size) {
                            by_partial
                                .entry((logical_size, h))
                                .or_default()
                                .push((nid, path));
                        }
                    }
                    for ((logical_size, _), grp) in by_partial {
                        if grp.len() >= 2 {
                            local_out.push((logical_size, grp));
                        }
                    }
                }
                if !local_out.is_empty()
                    && let Ok(mut guard) = partial_out.lock()
                {
                    guard.extend(local_out);
                }
            });
        }
    });
    check_cancel()?;

    let partial_buckets = partial_out.into_inner().unwrap_or_default();
    let jobs: Vec<(usize, u64, NodeId, PathBuf)> = partial_buckets
        .into_iter()
        .enumerate()
        .flat_map(|(bucket_id, (size, candidates))| {
            candidates
                .into_iter()
                .map(move |(nid, path)| (bucket_id, size, nid, path))
        })
        .collect();

    struct HashedCandidate {
        bucket_id: usize,
        size: u64,
        nid: NodeId,
        path: PathBuf,
        digest: [u8; 32],
    }

    // Stage 4 (Parallel): Full streaming hardware-accelerated BCrypt SHA-256 verification.
    let total_to_hash = jobs.len();
    let next_idx = AtomicUsize::new(0);
    let done_count = AtomicUsize::new(0);
    let progress_cb = Mutex::new(&mut on_progress);
    let results: Mutex<Vec<HashedCandidate>> = Mutex::new(Vec::with_capacity(total_to_hash));

    let h_workers = workers.min(total_to_hash.max(1));
    std::thread::scope(|scope_guard| {
        for _ in 0..h_workers {
            scope_guard.spawn(|| {
                let mut local = Vec::new();
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((bucket_id, size, nid, path)) = jobs.get(idx) else {
                        break;
                    };
                    if let Ok(Some((digest, bytes_read))) = full_file_sha256(path, cancel)
                        && bytes_read == *size
                    {
                        local.push(HashedCandidate {
                            bucket_id: *bucket_id,
                            size: *size,
                            nid: *nid,
                            path: path.clone(),
                            digest,
                        });
                    }
                    let done = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                    if (done == 1 || done.is_multiple_of(8) || done == total_to_hash)
                        && let Ok(mut cb) = progress_cb.lock()
                    {
                        cb(done, total_to_hash);
                    }
                }
                if !local.is_empty()
                    && let Ok(mut guard) = results.lock()
                {
                    guard.extend(local);
                }
            });
        }
    });
    check_cancel()?;

    struct DupAcc {
        size: u64,
        files: Vec<(NodeId, PathBuf)>,
    }
    let mut by_bucket_hash: HashMap<(usize, [u8; 32]), DupAcc> = HashMap::new();
    for item in results.into_inner().unwrap_or_default() {
        by_bucket_hash
            .entry((item.bucket_id, item.digest))
            .or_insert_with(|| DupAcc {
                size: item.size,
                files: Vec::new(),
            })
            .files
            .push((item.nid, item.path));
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for ((_, digest), DupAcc { size, mut files }) in by_bucket_hash {
        if files.len() < 2 {
            continue;
        }
        files.sort_by_cached_key(|(_, path)| duplicate_keep_score(path));
        let reclaimable = size.saturating_mul(files.len() as u64 - 1);
        groups.push(DuplicateGroup {
            size,
            reclaimable_bytes: reclaimable,
            hash_prefix: hex_digest_prefix(&digest),
            files,
        });
    }

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.hash_prefix.cmp(&b.hash_prefix))
            .then_with(|| a.files.first().map(|(_, p)| p).cmp(&b.files.first().map(|(_, p)| p)))
    });
    let total_reclaimable_bytes = groups.iter().map(|g| g.reclaimable_bytes).sum();

    Ok(DuplicateReport {
        roots: target_root_paths,
        min_bytes,
        scope,
        groups,
        total_reclaimable_bytes,
        hardlinks_skipped: hardlinks_skipped.into_inner(),
        technical_skipped,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// For tests and the demo screens (`--features demo`).
#[cfg(any(test, feature = "demo"))]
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
    let mut modified = vec![0; nodes.len()];
    aggregate(&mut nodes, &mut modified);
    let mut tree = DiskTree {
        root_path: PathBuf::from(root),
        children: (1..nodes.len() as u32).collect(),
        nodes,
        names,
        modified,
        volume_used_bytes: None,
        allocated_bytes: 0,
        hardlink_saved_bytes: 0,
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
        assert!(tree.detach_node(beta_id, false));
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
            modified: vec![0; nodes.len()],
            nodes,
            children,
            names,
            volume_used_bytes: Some(1200),
            allocated_bytes: 1000,
            hardlink_saved_bytes: 0,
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
            "SCANNED {} in {}ms | {} lógico | {} alocado | {} hardlinks | ({} arquivos, {} pastas, {} negadas, {} nuvem, +{} protegido) | RAM={}",
            target.root,
            tree.elapsed_ms,
            audit::bytes(root.bytes),
            audit::bytes(tree.allocated_bytes),
            audit::bytes(tree.hardlink_saved_bytes),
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
        assert!(!tree.detach_node(0, false));
        assert!(tree.detach_node(inner, false));
        assert_eq!((tree.node(0).unwrap().bytes, tree.node(0).unwrap().files), (80, 2));
        tree.detach_node(inner, false);
        assert_eq!((tree.node(0).unwrap().bytes, tree.node(0).unwrap().files), (80, 2));
        assert!(tree.detach_node(a, true));
        assert_eq!((tree.node(0).unwrap().bytes, tree.node(0).unwrap().files), (10, 1));
        assert!(tree.find_path(Path::new(r"C:\a")).is_none());

        // M3.2: Recycle Bin detach preserves volume_used_bytes; permanent detach decrements it.
        let mut vol_tree = tree_of(r"C:\", &[("a.bin", 60), ("b.bin", 40)]);
        vol_tree.volume_used_bytes = Some(1_000);
        vol_tree.allocated_bytes = 100;
        let id_a = vol_tree.find_path(Path::new(r"C:\a.bin")).unwrap();
        let id_b = vol_tree.find_path(Path::new(r"C:\b.bin")).unwrap();
        assert!(vol_tree.detach_node(id_a, false));
        assert_eq!(vol_tree.volume_used_bytes, Some(1_000));
        assert_eq!(vol_tree.allocated_bytes, 40);
        assert!(vol_tree.detach_node(id_b, true));
        assert_eq!(vol_tree.volume_used_bytes, Some(960));
        assert_eq!(vol_tree.allocated_bytes, 0);
    }

    #[test]
    fn duplicate_report_remove_paths_prunes_files_inside_deleted_directories() {
        let mut report = DuplicateReport {
            roots: vec![PathBuf::from(r"C:\")],
            min_bytes: 1024,
            scope: DuplicateScope::PersonalFiles,
            groups: vec![DuplicateGroup {
                size: 5_000,
                reclaimable_bytes: 5_000,
                hash_prefix: "deadbeef".into(),
                files: vec![
                    (1, PathBuf::from(r"C:\Fotos\A\img.jpg")),
                    (2, PathBuf::from(r"C:\Backup\B\img.jpg")),
                ],
            }],
            total_reclaimable_bytes: 5_000,
            hardlinks_skipped: 0,
            technical_skipped: 0,
            elapsed_ms: 1,
        };
        // Deleting parent folder `C:\Backup` must prune `C:\Backup\B\img.jpg` and dissolve the singleton group.
        report.remove_paths(&HashSet::new(), &[r"C:\Backup".to_owned()]);
        assert!(report.groups.is_empty());
        assert_eq!(report.total_reclaimable_bytes, 0);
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

    #[test]
    fn nt_scanner_detects_ntfs_hardlinks_and_allocated_bytes() {
        let base = audit::test_dir().join(format!(
            "rastro-hardlink-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let original = base.join("orig.bin");
        let link = base.join("link.bin");
        fs::write(&original, vec![7u8; 64 * 1024]).unwrap();
        let linked = fs::hard_link(&original, &link).is_ok();

        let idle = AtomicBool::new(false);
        let tree = scan_disk(&base, &idle, &idle, |_| {}).unwrap();
        if linked {
            assert_eq!(tree.node(0).unwrap().files, 2);
            assert_eq!(tree.node(0).unwrap().bytes, 128 * 1024);
            assert_eq!(tree.hardlink_saved_bytes, 64 * 1024);
            assert!(tree.allocated_bytes >= 64 * 1024 && tree.allocated_bytes < 128 * 1024);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn personal_duplicate_filter_blocks_appdata_dotfolders_builds_and_binaries() {
        let root_c = Path::new(r"C:\");
        let root_d = Path::new(r"D:\");
        assert!(!is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\.codex\plugins\.plugin-appserver\codex.exe"),
            root_c
        ));
        assert!(!is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\AppData\Local\OpenAI\Codex\bin\codex.exe"),
            root_c
        ));
        assert!(!is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\AppData\Local\antigravity-updater\installer.exe"),
            root_c
        ));
        assert!(!is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\AppData\Local\electron\Cache\electron-v40.zip"),
            root_c
        ));
        assert!(!is_safe_personal_duplicate_path(
            Path::new(r"D:\Projetos\App\target\release\central.lib"),
            root_d
        ));
        assert!(!is_safe_personal_duplicate_path(
            Path::new(r"D:\Tools\amd_fidelityfx_upscaler_dx12.dll"),
            root_d
        ));

        assert!(is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\Downloads\setup-v2.exe"),
            root_c
        ));
        assert!(is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\Pictures\ferias.png"),
            root_c
        ));
        assert!(is_safe_personal_duplicate_path(
            Path::new(r"D:\Videos\clip_01.mp4"),
            root_d
        ));
        assert!(is_safe_personal_duplicate_path(
            Path::new(r"C:\Users\alice\Documents\manual.pdf"),
            root_c
        ));
        assert!(is_safe_personal_duplicate_path(
            Path::new(r"D:\Backups\fotos-2025.zip"),
            root_d
        ));
    }

    #[test]
    fn duplicate_finder_personal_mode_verifies_sha256_and_skips_hardlinks() {
        let base = audit::test_dir().join(format!(
            "rastro-dups-safe-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let docs = base.join("Documentos");
        let backups = base.join("Backups");
        fs::create_dir_all(&docs).unwrap();
        fs::create_dir_all(&backups).unwrap();

        let payload: Vec<u8> = (0..20_000).map(|i| ((i * 31) & 0xFF) as u8).collect();
        let mut diff_mid = payload.clone();
        diff_mid[10_000] ^= 0xFF;

        let pdf_a = docs.join("manual.pdf");
        let pdf_b = backups.join("manual-copia.pdf");
        let hardlink_a = docs.join("manual-link.pdf");
        let pdf_diff = docs.join("manual-editado.pdf");
        let dll_a = docs.join("helper.dll");
        let dll_b = backups.join("helper.dll");

        fs::write(&pdf_a, &payload).unwrap();
        fs::write(&pdf_b, &payload).unwrap();
        fs::write(&pdf_diff, &diff_mid).unwrap();
        fs::write(&dll_a, &payload).unwrap();
        fs::write(&dll_b, &payload).unwrap();
        let linked = fs::hard_link(&pdf_a, &hardlink_a).is_ok();

        let idle = AtomicBool::new(false);
        let tree = scan_disk(&base, &idle, &idle, |_| {}).unwrap();
        let report = find_duplicates(
            &tree,
            10_000,
            DuplicateScope::PersonalFiles,
            &[],
            &idle,
            |_, _| {},
        )
        .unwrap();

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].files.len(), 2);
        assert_eq!(report.groups[0].reclaimable_bytes, 20_000);
        assert!(report.technical_skipped >= 2);
        if linked {
            assert_eq!(report.hardlinks_skipped, 1);
        }

        let to_hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            to_hex(Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        if let Some(mut hw) = BcryptHasher::new() {
            assert!(hw.update(b"abc"));
            assert_eq!(
                to_hex(hw.finish().unwrap()),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn find_duplicates_across_multiple_roots_and_deduplicates_overlapping_trees() {
        let base = audit::test_dir().join(format!(
            "rastro-dups-multi-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root_a = base.join("DiscoA");
        let root_b = base.join("DiscoB");
        let sub_a = root_a.join("Fotos");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        let payload_shared = vec![0x5Au8; 16_000];
        let payload_unique = vec![0xA5u8; 16_000];
        fs::write(sub_a.join("viagem.jpg"), &payload_shared).unwrap();
        fs::write(sub_a.join("unica.jpg"), &payload_unique).unwrap();
        fs::write(root_b.join("backup_viagem.jpg"), &payload_shared).unwrap();

        let idle = AtomicBool::new(false);
        let tree_a = scan_disk(&root_a, &idle, &idle, |_| {}).unwrap();
        let tree_b = scan_disk(&root_b, &idle, &idle, |_| {}).unwrap();
        let tree_sub = scan_disk(&sub_a, &idle, &idle, |_| {}).unwrap();

        // Single root alone has no duplicates.
        let solo = find_duplicates(&tree_a, 4096, DuplicateScope::PersonalFiles, &[], &idle, |_, _| {})
            .unwrap();
        assert!(solo.groups.is_empty());

        // Across DiscoA + DiscoB finds the cross-root duplicate pair.
        let across = find_duplicates_across(
            &[&tree_a, &tree_b],
            4096,
            DuplicateScope::PersonalFiles,
            &[],
            &idle,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(across.roots.len(), 2);
        assert_eq!(across.groups.len(), 1);
        assert_eq!(across.groups[0].files.len(), 2);
        assert_eq!(across.total_reclaimable_bytes, 16_000);

        // Overlapping roots (DiscoA + DiscoA\Fotos) must NOT report `unica.jpg` as a self-duplicate.
        let overlap = find_duplicates_across(
            &[&tree_a, &tree_sub],
            4096,
            DuplicateScope::PersonalFiles,
            &[],
            &idle,
            |_, _| {},
        )
        .unwrap();
        assert!(overlap.groups.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn find_duplicates_in_limits_search_to_selected_subfolder() {
        let base = audit::test_dir().join(format!(
            "rastro-dups-sub-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let inside = base.join("Dentro");
        let inside_nested = inside.join("Sub");
        let outside = base.join("Fora");
        let appdata_custom = base.join("AppData").join("Custom");
        fs::create_dir_all(&inside_nested).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&appdata_custom).unwrap();

        let payload_in = vec![0x11u8; 12_000];
        let payload_cross = vec![0x22u8; 14_000];
        let payload_out = vec![0x33u8; 16_000];
        let payload_app = vec![0x44u8; 10_000];

        fs::write(inside.join("foto_a.jpg"), &payload_in).unwrap();
        fs::write(inside_nested.join("foto_b.jpg"), &payload_in).unwrap();
        fs::write(inside.join("cruzada.jpg"), &payload_cross).unwrap();

        fs::write(outside.join("fora_1.jpg"), &payload_out).unwrap();
        fs::write(outside.join("fora_2.jpg"), &payload_out).unwrap();
        fs::write(outside.join("cruzada_copia.jpg"), &payload_cross).unwrap();

        fs::write(appdata_custom.join("item_1.jpg"), &payload_app).unwrap();
        fs::write(appdata_custom.join("item_2.jpg"), &payload_app).unwrap();

        let idle = AtomicBool::new(false);
        let tree = scan_disk(&base, &idle, &idle, |_| {}).unwrap();
        let inside_id = tree.find_path(&inside).unwrap();
        let appdata_id = tree.find_path(&appdata_custom).unwrap();

        // Restricting to `Dentro` must only find `foto_a.jpg` + `foto_b.jpg`, ignoring `Fora`
        // and ignoring cross-folder pairs with one copy outside `Dentro`.
        let sub_report = find_duplicates_in(
            &[(&tree, inside_id)],
            4_096,
            DuplicateScope::PersonalFiles,
            &[],
            &idle,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(sub_report.roots, vec![inside.clone()]);
        assert_eq!(sub_report.groups.len(), 1);
        assert_eq!(sub_report.groups[0].size, 12_000);
        assert_eq!(sub_report.groups[0].reclaimable_bytes, 12_000);
        assert!(
            sub_report.groups[0]
                .files
                .iter()
                .all(|(_, path)| path.starts_with(&inside))
        );

        // Targeting `AppData\Custom` directly in a parent tree evaluates `PersonalFiles`
        // relative to `AppData\Custom`, matching a direct scan of that subfolder.
        let app_report = find_duplicates_in(
            &[(&tree, appdata_id)],
            4_096,
            DuplicateScope::PersonalFiles,
            &[],
            &idle,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(app_report.roots, vec![appdata_custom.clone()]);
        assert_eq!(app_report.groups.len(), 1);
        assert_eq!(app_report.groups[0].size, 10_000);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn search_files_filters_by_needle_ext_and_min_bytes() {
        let tree = tree_of(
            r"C:\",
            &[
                (r"jogos\a\dados.PAK", 900),
                (r"jogos\b\dados2.pak", 300),
                (r"videos\filme.mp4", 800),
                (r"videos\clipe.MP4", 300),
                (r"videos\.mp4", 500),
                (r"docs\vazio.txt", 0),
                (r"docs\manual.pdf", 300),
                (r"docs\README", 600),
            ],
        );

        let names_and_sizes = |hits: Vec<(NodeId, u64)>| -> Vec<(String, u64)> {
            hits.into_iter()
                .map(|(id, bytes)| (tree.node_name(id).to_owned(), bytes))
                .collect()
        };

        // Extension filter is case-insensitive and ignores dotfiles with empty stem (`.mp4`).
        let mp4s = tree.search_files(0, "", &["mp4".into()], 0, None);
        assert_eq!(
            names_and_sizes(mp4s),
            vec![("filme.mp4".into(), 800), ("clipe.MP4".into(), 300)]
        );

        // Combined substring + multi-extension filter.
        let dados = tree.search_files(0, "DADOS", &["pak".into(), "mp4".into()], 0, None);
        assert_eq!(
            names_and_sizes(dados),
            vec![("dados.PAK".into(), 900), ("dados2.pak".into(), 300)]
        );

        // `min_bytes` filters out smaller files.
        let all_ge_300 = tree.search_files(0, "", &[], 300, None);
        assert_eq!(all_ge_300.len(), 7);
        assert!(all_ge_300.iter().all(|&(_, b)| b >= 300));
        assert!(all_ge_300.is_sorted_by(|a, b| a.1 >= b.1));

        // Zero-byte files match when `min_bytes == 0`.
        let empty_txts = tree.search_files(0, "", &["txt".into()], 0, None);
        assert_eq!(names_and_sizes(empty_txts), vec![("vazio.txt".into(), 0)]);

        // Subfolder scope only visits descendants of that folder.
        let videos = tree.find_path(Path::new(r"C:\videos")).unwrap();
        assert!(tree.search_files(videos, "", &["pak".into()], 0, None).is_empty());
        assert_eq!(
            names_and_sizes(tree.search_files(videos, "", &["mp4".into()], 0, None)),
            vec![("filme.mp4".into(), 800), ("clipe.MP4".into(), 300)]
        );

        // Out-of-bounds or file nodes return empty.
        assert!(tree.search_files(9999, "", &[], 0, None).is_empty());
        let readme = tree.find_path(Path::new(r"C:\docs\README")).unwrap();
        assert!(tree.search_files(readme, "", &[], 0, None).is_empty());
    }

    #[test]
    fn a_folder_has_the_date_of_its_newest_file() {
        let base = audit::test_dir().join(format!("rastro-datas-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let write = |rel: &str, unix: u64| {
            let path = base.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"dados").unwrap();
            let when = std::time::UNIX_EPOCH + Duration::from_secs(unix);
            fs::File::options().write(true).open(&path).unwrap().set_modified(when).unwrap();
        };
        write(r"velho\build\a.bin", 1_000_000_000);
        write(r"novo\build\b.bin", 1_100_000_000);
        write(r"novo\build\sub\c.bin", 1_700_000_000);
        fs::create_dir_all(base.join(r"vazio\build")).unwrap();
        let idle = AtomicBool::new(false);
        let mut tree = scan_disk(&base, &idle, &idle, |_| {}).unwrap();
        let _ = fs::remove_dir_all(&base);

        let id = |tree: &DiskTree, rel: &str| tree.find_path(&base.join(rel)).unwrap();
        assert_eq!(tree.modified(id(&tree, r"velho\build\a.bin")), Some(1_000_000_000));
        assert_eq!(tree.modified(id(&tree, "velho")), Some(1_000_000_000));
        assert_eq!(tree.modified(id(&tree, r"novo\build")), Some(1_700_000_000));
        assert_eq!(tree.modified(id(&tree, "vazio")), None);
        assert_eq!(tree.modified(0), Some(1_700_000_000));

        // An empty folder has no date, so it is not said to be old.
        let build = ["build".to_owned()];
        let old = tree.search_folders(0, &build, 0, Some(1_500_000_000));
        assert_eq!(old, [(id(&tree, r"velho\build"), 5)]);
        assert_eq!(tree.search_files(0, "", &[], 0, Some(1_500_000_000)).len(), 2);
        assert_eq!(tree.search_files(0, "", &[], 0, Some(1_000_000_000)).len(), 0);
        let build_id = id(&tree, r"velho\build");
        tree.nodes[build_id as usize].set_partial(true);
        assert!(tree.search_folders(0, &build, 0, Some(1_500_000_000)).is_empty());

        // Without its newest file, a folder is as old as the next one.
        let newest = id(&tree, r"novo\build\sub");
        assert!(tree.detach_node(newest, false));
        assert_eq!(tree.modified(id(&tree, "novo")), Some(1_100_000_000));
        assert_eq!(tree.modified(0), Some(1_100_000_000));
    }

    #[test]
    fn search_folders_counts_only_the_outermost_match() {
        let tree = tree_of(
            r"C:\",
            &[
                (r"app\build\saida.bin", 500),
                (r"app\build\sub\Build\x.bin", 200),
                (r"lib\BUILD\y.bin", 300),
                (r"lib\rebuild-cache\z.bin", 900),
                (r"lib\target\w.bin", 50),
                (r"docs\build", 800),
            ],
        );
        let paths = |folder, names: &[&str], min_bytes| -> Vec<(PathBuf, u64)> {
            let names: Vec<String> = names.iter().map(|&n| n.to_owned()).collect();
            tree.search_folders(folder, &names, min_bytes, None)
                .into_iter()
                .map(|(id, bytes)| (tree.full_path(id), bytes))
                .collect()
        };
        let expect = |list: &[(&str, u64)]| -> Vec<(PathBuf, u64)> {
            list.iter().map(|&(path, bytes)| (PathBuf::from(path), bytes)).collect()
        };
        assert_eq!(
            paths(0, &["build", "target"], 0),
            expect(&[(r"C:\app\build", 700), (r"C:\lib\BUILD", 300), (r"C:\lib\target", 50)])
        );
        assert_eq!(paths(0, &["build", "target"], 400), expect(&[(r"C:\app\build", 700)]));
        // The folder asked about is not a result, but what is inside it is.
        let build = tree.find_path(Path::new(r"C:\app\build")).unwrap();
        assert_eq!(paths(build, &["build"], 0), expect(&[(r"C:\app\build\sub\Build", 200)]));
    }

    #[test]
    fn recommended_keep_index_prefers_permanent_paths_and_breaks_ties_deterministically() {
        let empty: &[(NodeId, PathBuf)] = &[];
        assert_eq!(recommended_keep_index(empty), 0);
        assert_eq!(recommended_keep_index(&[(1u64, PathBuf::from(r"C:\Fotos\a.jpg"))]), 0);

        // Prefers permanent folder over Downloads + copy suffix.
        let downloads_vs_fotos = vec![
            (1u64, PathBuf::from(r"C:\Users\u\Downloads\viagem (1).jpg")),
            (2u64, PathBuf::from(r"C:\Fotos\viagem.jpg")),
        ];
        assert_eq!(recommended_keep_index(&downloads_vs_fotos), 1);

        // Permanent folder still wins even when deeper and longer than Downloads.
        let deep_permanent_vs_short_downloads: Vec<(NodeId, PathBuf)> = vec![
            (1, PathBuf::from(r"C:\Downloads\a.jpg")),
            (2, PathBuf::from(r"C:\Users\u\Pictures\2025\Ferias\a.jpg")),
        ];
        assert_eq!(recommended_keep_index(&deep_permanent_vs_short_downloads), 1);

        // Penalizes transient ("Área de Trabalho") and backup folders relative to normal folders.
        let desktop_backup_docs = vec![
            (1, PathBuf::from(r"C:\Users\u\Área de Trabalho\doc.pdf")),
            (2, PathBuf::from(r"C:\Users\u\Backups\doc.pdf")),
            (3, PathBuf::from(r"C:\Users\u\Documentos\doc.pdf")),
        ];
        assert_eq!(recommended_keep_index(&desktop_backup_docs), 2);

        // Penalizes copy suffixes (case-insensitive) without mistaking years like "(2024)".
        let suffix_cases = vec![
            (1, PathBuf::from(r"C:\Docs\relatorio - Cópia.pdf")),
            (2, PathBuf::from(r"C:\Docs\relatorio (2).pdf")),
            (3, PathBuf::from(r"C:\Docs\relatorio_copy.pdf")),
            (4, PathBuf::from(r"C:\Docs\relatorio.pdf")),
        ];
        assert_eq!(recommended_keep_index(&suffix_cases), 3);
        assert!(has_duplicate_copy_suffix("foto (1)"));
        assert!(has_duplicate_copy_suffix("foto (99)"));
        assert!(!has_duplicate_copy_suffix("foto (0)"));
        assert!(!has_duplicate_copy_suffix("foto (2024)"));

        // Deterministic tie-breaking: shallower depth, then shorter length, then lexicographical.
        let by_depth = vec![
            (1, PathBuf::from(r"C:\A\B\x.jpg")),
            (2, PathBuf::from(r"C:\PastaLonga\x.jpg")),
        ];
        assert_eq!(recommended_keep_index(&by_depth), 1);

        let by_len = vec![
            (1, PathBuf::from(r"C:\FotosLonga\a.jpg")),
            (2, PathBuf::from(r"C:\Fotos\a.jpg")),
        ];
        assert_eq!(recommended_keep_index(&by_len), 1);

        let by_lex = vec![
            (1, PathBuf::from(r"C:\FotosB\a.jpg")),
            (2, PathBuf::from(r"C:\FotosA\a.jpg")),
        ];
        assert_eq!(recommended_keep_index(&by_lex), 1);
    }

    #[test]
    fn scan_disk_with_hint_matches_scan_disk_on_temp_dir() {
        let base = audit::test_dir().join(format!(
            "rastro-hint-{}-{}",
            std::process::id(),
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

        let idle = AtomicBool::new(false);
        let plain = scan_disk(&base, &idle, &idle, |_| {}).unwrap();
        let hinted = scan_disk_with_hint(&base, Some((1_024, 16_384)), &idle, &idle, |_| {}).unwrap();
        let zero_hint = scan_disk_with_hint(&base, Some((0, 0)), &idle, &idle, |_| {}).unwrap();

        let top = |tree: &DiskTree| -> Vec<(String, u64)> {
            tree.children_of(0)
                .iter()
                .map(|&id| (tree.node_name(id).to_owned(), tree.node(id).unwrap().bytes))
                .collect()
        };

        for other in [&hinted, &zero_hint] {
            assert_eq!(other.root_path, plain.root_path);
            assert_eq!(other.nodes.len(), plain.nodes.len());
            assert_eq!(other.node(0).unwrap().bytes, plain.node(0).unwrap().bytes);
            assert_eq!(other.node(0).unwrap().files, plain.node(0).unwrap().files);
            assert_eq!(other.node(0).unwrap().dirs(), plain.node(0).unwrap().dirs());
            assert_eq!(top(other), top(&plain));
            for rel in [
                alpha.join("small.txt"),
                beta.join("huge.pak"),
                base.join("root.bin"),
            ] {
                let id_a = plain.find_path(&rel).unwrap();
                let id_b = other.find_path(&rel).unwrap();
                assert_eq!(other.node(id_b).unwrap().bytes, plain.node(id_a).unwrap().bytes);
                assert_eq!(other.full_path(id_b), plain.full_path(id_a));
            }
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[ignore]
    fn live_personal_duplicates_diagnostic() {
        let idle = AtomicBool::new(false);
        let apps = audit::installed();
        let installed_roots: Vec<String> = apps
            .iter()
            .filter(|a| !a.stale && !a.location.trim().is_empty())
            .map(|a| a.location.clone())
            .collect();
        for drv in [r"C:\", r"D:\"] {
            if !Path::new(drv).exists() {
                continue;
            }
            let tree = scan_disk(Path::new(drv), &idle, &idle, |_| {}).expect("scan failed");
            let dups = find_duplicates(
                &tree,
                1024 * 1024,
                DuplicateScope::PersonalFiles,
                &installed_roots,
                &idle,
                |_, _| {},
            )
            .expect("dups failed");
            println!(
                "\n=== PERSONAL DUPLICATES on {} (>= 1 MiB) ===\nGroups: {} | Reclaimable: {} | Hardlinks skipped: {} | Technical skipped: {} | Time: {} ms",
                drv,
                dups.groups.len(),
                audit::bytes(dups.total_reclaimable_bytes),
                dups.hardlinks_skipped,
                dups.technical_skipped,
                dups.elapsed_ms
            );
            for g in dups.groups.iter().take(10) {
                println!(
                    "  {} x {} copias = {} recuperavel [{}]",
                    audit::bytes(g.size),
                    g.files.len(),
                    audit::bytes(g.reclaimable_bytes),
                    g.hash_prefix
                );
                for (_, p) in g.files.iter().take(4) {
                    println!("    - {}", p.display());
                }
            }
        }
    }
}
