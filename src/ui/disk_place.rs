//! Where the user is in a disk map: the open folder, how they got there and what the list shows.

use crate::disk_map::{self, DiskNode, DiskTree, NodeId};
use std::collections::HashSet;

#[derive(Clone, Default)]
pub struct DiskPlace {
    pub folder: NodeId,
    pub selected: Option<NodeId>,
    /// Folders that show their content in the list without being opened.
    expanded: HashSet<NodeId>,
    /// Folders seen before this one and what was selected in them, latest at the end.
    back: Vec<(NodeId, Option<NodeId>)>,
}

impl DiskPlace {
    pub fn open(&mut self, folder: NodeId) {
        if folder == self.folder {
            return;
        }
        self.back.push((self.folder, self.selected));
        self.folder = folder;
        self.selected = None;
        // The first of the two clicks that opened it from the list also expanded it there.
        self.expanded.remove(&folder);
    }

    pub fn previous(&self) -> Option<NodeId> {
        self.back.last().map(|&(folder, _)| folder)
    }

    pub fn go_back(&mut self) -> bool {
        let Some((folder, selected)) = self.back.pop() else {
            return false;
        };
        self.folder = folder;
        self.selected = selected;
        true
    }

    pub fn is_expanded(&self, folder: NodeId) -> bool {
        self.expanded.contains(&folder)
    }

    pub fn toggle(&mut self, folder: NodeId) {
        if !self.expanded.remove(&folder) {
            self.expanded.insert(folder);
        }
    }

    /// Follows a change in the map. `now` gives the item that took the place of another, if any.
    /// Returns whether the open folder is still there.
    pub fn follow(&mut self, now: impl Fn(NodeId) -> Option<NodeId>) -> bool {
        let folder = now(self.folder);
        self.folder = folder.unwrap_or(0);
        self.selected = self.selected.filter(|_| folder.is_some()).and_then(&now);
        self.expanded = self.expanded.iter().filter_map(|&id| now(id)).collect();
        self.back = self
            .back
            .iter()
            .filter_map(|&(id, selected)| Some((now(id)?, selected.and_then(&now))))
            .collect();
        // Going back has to lead somewhere else.
        self.back.dedup_by_key(|entry| entry.0);
        while self.previous() == Some(self.folder) {
            self.back.pop();
        }
        folder.is_some()
    }

    /// Row of the list that is, or contains, `id`.
    pub fn row_of(&self, tree: &DiskTree, id: NodeId) -> NodeId {
        let (mut row, mut at) = (id, id);
        while let Some(parent) = tree.node(at).and_then(DiskNode::parent) {
            if parent == self.folder {
                break;
            }
            if !self.is_expanded(parent) {
                row = parent;
            }
            at = parent;
        }
        row
    }

    /// Items of the open folder whose name has `needle`, each followed by its content when expanded.
    pub fn rows(&self, tree: &DiskTree, needle: &str) -> Vec<DiskRow> {
        let mut rows = Vec::new();
        for (group, &id) in tree.children_of(self.folder).iter().enumerate() {
            if disk_map::contains_text(tree.node_name(id), needle) {
                self.add_rows(tree, DiskRow { id, group, depth: 0 }, &mut rows);
            }
        }
        rows
    }

    fn add_rows(&self, tree: &DiskTree, row: DiskRow, rows: &mut Vec<DiskRow>) {
        rows.push(row);
        if self.is_expanded(row.id) {
            for &id in tree.children_of(row.id) {
                let depth = row.depth + 1;
                self.add_rows(tree, DiskRow { id, depth, ..row }, rows);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskRow {
    pub id: NodeId,
    /// Position of its folder in the open one, which gives the color.
    pub group: usize,
    /// Number of expanded folders it is inside of.
    pub depth: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_map::tests::tree_of;
    use std::path::Path;

    fn sample() -> DiskTree {
        tree_of(
            r"C:\",
            &[
                (r"jogos\a\dados.pak", 900),
                (r"jogos\b.pak", 300),
                (r"videos\filme.mp4", 800),
                ("nota.txt", 1),
            ],
        )
    }

    fn id(tree: &DiskTree, path: &str) -> NodeId {
        tree.find_path(Path::new(path)).unwrap()
    }

    fn listed<'a>(place: &DiskPlace, tree: &'a DiskTree, needle: &str) -> Vec<(&'a str, usize, usize)> {
        place
            .rows(tree, needle)
            .iter()
            .map(|row| (tree.node_name(row.id), row.group, row.depth))
            .collect()
    }

    #[test]
    fn expanded_folders_list_their_content_by_size() {
        let tree = sample();
        let mut place = DiskPlace::default();
        assert_eq!(
            listed(&place, &tree, ""),
            [("jogos", 0, 0), ("videos", 1, 0), ("nota.txt", 2, 0)]
        );
        place.toggle(id(&tree, r"C:\jogos"));
        place.toggle(id(&tree, r"C:\jogos\a"));
        assert_eq!(
            listed(&place, &tree, "JOGOS"),
            [("jogos", 0, 0), ("a", 0, 1), ("dados.pak", 0, 2), ("b.pak", 0, 1)]
        );
        // A folder inside a collapsed one waits for it.
        place.toggle(id(&tree, r"C:\jogos"));
        assert_eq!(listed(&place, &tree, "").len(), 3);
    }

    #[test]
    fn block_of_the_map_points_to_the_row_that_shows_it() {
        let tree = sample();
        let mut place = DiskPlace::default();
        let (games, inner) = (id(&tree, r"C:\jogos"), id(&tree, r"C:\jogos\a"));
        let file = id(&tree, r"C:\jogos\a\dados.pak");
        assert_eq!(place.row_of(&tree, file), games);
        place.toggle(inner);
        assert_eq!(place.row_of(&tree, file), games);
        place.toggle(games);
        assert_eq!(place.row_of(&tree, file), file);
        place.toggle(inner);
        assert_eq!(place.row_of(&tree, file), inner);
    }

    #[test]
    fn going_back_restores_the_folder_and_the_selection() {
        let tree = sample();
        let (games, inner) = (id(&tree, r"C:\jogos"), id(&tree, r"C:\jogos\a"));
        let mut place = DiskPlace::default();
        assert!(!place.go_back());
        place.selected = Some(games);
        place.open(games);
        place.open(games);
        place.open(inner);
        place.open(0);
        assert_eq!((place.folder, place.selected), (0, None));
        assert!(place.go_back());
        assert_eq!(place.folder, inner);
        assert!(place.go_back());
        assert!(place.go_back());
        assert_eq!((place.folder, place.selected), (0, Some(games)));
        assert_eq!(place.previous(), None);
    }

    #[test]
    fn place_survives_a_new_map_without_the_removed_folders() {
        let old = sample();
        let new = tree_of(
            r"C:\",
            &[(r"novo\x.zip", 9000), (r"jogos\b.pak", 300), (r"videos\filme.mp4", 800)],
        );
        let moved = |node: NodeId| new.find_path(&old.full_path(node));
        let (games, inner) = (id(&old, r"C:\jogos"), id(&old, r"C:\jogos\a"));
        let mut place = DiskPlace::default();
        place.toggle(id(&old, r"C:\videos"));
        place.toggle(inner);
        place.open(games);
        place.open(inner);
        place.open(games);

        let mut kept = place.clone();
        assert!(kept.follow(moved));
        assert_eq!(kept.folder, id(&new, r"C:\jogos"));
        assert!(kept.is_expanded(id(&new, r"C:\videos")));
        // Between the two visits to "jogos" there was only the folder that is gone.
        assert_eq!(kept.previous(), Some(0));

        place.open(inner);
        assert!(!place.follow(moved));
        assert_eq!((place.folder, place.selected), (0, None));
    }
}
