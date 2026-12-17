use crate::{
    audit, cleanup,
    disk_map::{
        self, CONTAINER_HEADER, DiskNode, DiskTree, DriveInfo, LayoutRect, NodeId, TreemapTile,
    },
    ui::{
        AppData, CleanupItemSpec, DiskColorMode, DiskListMode, Tab, UiAction, UiInputs, ViewCaches,
        components::{
            checkbox, danger_button, elided, elided_path, empty_state, finish_button, focus_ring,
            hrow, icon_button, menu_item, paint_left_center, primary_button, search_input,
            secondary_button, segmented_tabs, semantic_badge, split_widths, storage_bar,
            vertical_split_divider, virtual_rows,
        },
        count_of, disk_cache_key, disk_colors,
        disk_place::DiskRow,
        icons::{Icon, draw_icon, paint_icon},
        theme::{Palette, font_body, font_mono, font_semibold},
        thousands,
    },
};
use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, Galley, Pos2, Rect, RichText, Sense, Stroke, Vec2,
    WidgetInfo, WidgetType, pos2,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const ROW_HEIGHT: f32 = 32.0;
const CARD_HEIGHT: f32 = 50.0;
const DETAILS_HEIGHT: f32 = 62.0;

pub fn render(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &mut ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    render_header(ui, data, inputs, p, actions);
    ui.add_space(6.0);
    render_places(ui, data, p, actions);
    ui.add_space(4.0);

    if data.disk_scan_blocking() {
        render_scanning(ui, data, p, actions);
    } else if let Some(tree) = &data.disk_tree {
        render_map_screen(ui, tree, data, inputs, caches, p, actions);
    } else {
        empty_state(
            ui,
            p,
            Icon::HardDrive,
            "Veja o que ocupa espaço",
            "Escolha uma unidade acima. O mapa mostra as pastas e os arquivos no tamanho que eles ocupam.",
        );
    }
}

fn render_header(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    hrow(ui, 34.0, |ui| {
        ui.label(
            RichText::new("Disco")
                .font(font_semibold(20.0))
                .color(p.text_primary),
        );
        let map = data.disk_tree.as_ref().filter(|_| !data.disk_scan_blocking());
        if map.is_some() {
            ui.add_space(10.0);
            segmented_tabs(
                ui,
                p,
                &mut inputs.disk_color_mode,
                &[
                    (DiskColorMode::ByFolder, "Por pasta"),
                    (DiskColorMode::ByCategory, "Por tipo"),
                ],
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            render_options(ui, data, p, actions);
            if secondary_button(
                ui,
                p,
                Some(Icon::FolderOpen),
                "Escolher pasta…",
                !data.disk_scan_blocking(),
            )
            .on_hover_text("Mapeia só uma pasta em vez da unidade inteira")
            .clicked()
            {
                actions.push(UiAction::PickDiskFolder);
            }
            let Some(tree) = map else {
                return;
            };
            if data.is_disk_scanning(&tree.root_path.to_string_lossy()) {
                if icon_button(ui, p, Icon::Close, "Cancelar a atualização", true).clicked() {
                    actions.push(UiAction::CancelDiskScan);
                }
                ui.add(egui::Spinner::new().size(13.0).color(p.accent));
                muted(ui, p, "Atualizando…");
            } else {
                if icon_button(ui, p, Icon::Refresh, "Mapear de novo (F5)", true).clicked() {
                    actions.push(UiAction::ScanDisk(tree.root_path.clone()));
                }
                muted(ui, p, &format!("Mapeado {}", audit::format_age(tree.scanned_at)));
            }
        });
    });
}

fn muted(ui: &mut egui::Ui, p: &Palette, text: &str) {
    ui.label(RichText::new(text).font(font_body(12.0)).color(p.text_muted));
}

fn render_options(ui: &mut egui::Ui, data: &AppData, p: &Palette, actions: &mut Vec<UiAction>) {
    let button = icon_button(ui, p, Icon::More, "Opções", true);
    egui::Popup::menu(&button)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .layout(egui::Layout::top_down(egui::Align::LEFT))
        .show(|ui| {
            ui.set_width(270.0);
            let mut auto_scan = data.auto_scan_disks;
            if checkbox(ui, p, &mut auto_scan, "Mapear as unidades ao abrir o Rastro").clicked() {
                actions.push(UiAction::ToggleAutoScanDisks);
            }
            muted(
                ui,
                p,
                "Feito em segundo plano e com baixa prioridade. Unidades removíveis ficam de fora.",
            );
        });
}

/// Drives of the computer, followed by the folders mapped on their own.
fn render_places(ui: &mut egui::Ui, data: &AppData, p: &Palette, actions: &mut Vec<UiAction>) {
    const GAP: f32 = 8.0;
    let target = data.disk_scan_target.as_deref().map(disk_cache_key);
    let active = if data.disk_scan_blocking() {
        target.clone()
    } else {
        data.disk_tree.as_ref().map(|t| disk_cache_key(&t.root_path))
    };
    let is_drive = |key: &str| data.disk_drives.iter().any(|d| d.root.to_lowercase() == key);
    let folders: Vec<&DiskTree> = data
        .disk_tree
        .iter()
        .chain(data.disk_cache.values().map(|c| &c.tree))
        .map(AsRef::as_ref)
        .filter(|t| !is_drive(&disk_cache_key(&t.root_path)))
        .collect();
    let count = data.disk_drives.len() + folders.len();
    if count == 0 {
        return;
    }
    let total = ui.available_width();
    let per_row = (((total + GAP) / (190.0 + GAP)) as usize).clamp(1, count);
    let width = ((total + GAP) / per_row as f32 - GAP).floor().min(270.0);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::splat(GAP);
        for drive in &data.disk_drives {
            let key = drive.root.to_lowercase();
            let scanning = data.disk_scan_busy && target.as_ref() == Some(&key);
            let shown = active.as_ref() == Some(&key);
            let state = if shown {
                ""
            } else if scanning {
                "\nMapeando em segundo plano. Clique para acompanhar."
            } else if data.is_disk_cached(&drive.root) {
                "\nJá mapeada. Clique para ver."
            } else {
                "\nClique para mapear."
            };
            let card = PlaceCard {
                icon: Icon::HardDrive,
                name: &drive.label,
                detail: &drive.volume_name,
                right: if scanning {
                    "Mapeando…".into()
                } else {
                    format!("{} livres", audit::bytes(drive.free_bytes))
                },
                used: Some(used_fraction(drive)),
                active: shown,
                busy: scanning,
                tooltip: format!(
                    "{} de {} em uso{state}",
                    audit::bytes(drive.used_bytes),
                    audit::bytes(drive.total_bytes),
                ),
            };
            if card.show(ui, p, width) {
                actions.push(UiAction::SelectDisk(PathBuf::from(&drive.root)));
            }
        }
        for tree in folders {
            let card = PlaceCard {
                icon: Icon::Folder,
                name: tree.node_name(0),
                detail: "",
                right: audit::bytes(tree.node(0).map_or(0, |n| n.bytes)),
                used: None,
                active: active.as_ref() == Some(&disk_cache_key(&tree.root_path)),
                busy: false,
                tooltip: tree.root_path.to_string_lossy().into_owned(),
            };
            if card.show(ui, p, width) {
                actions.push(UiAction::SelectDisk(tree.root_path.clone()));
            }
        }
    });
}

fn used_fraction(drive: &DriveInfo) -> f32 {
    (drive.used_bytes as f64 / drive.total_bytes.max(1) as f64).clamp(0.0, 1.0) as f32
}

struct PlaceCard<'a> {
    icon: Icon,
    name: &'a str,
    detail: &'a str,
    right: String,
    /// Fraction of the drive in use. Folders show their path instead of a bar.
    used: Option<f32>,
    active: bool,
    busy: bool,
    tooltip: String,
}

impl PlaceCard<'_> {
    fn show(self, ui: &mut egui::Ui, p: &Palette, width: f32) -> bool {
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, CARD_HEIGHT), Sense::click());
        let (bg, border) = if self.active {
            (p.surface_active, p.border_strong)
        } else if response.hovered() {
            (p.surface_hover, p.border)
        } else {
            (p.surface, p.border)
        };
        ui.painter().rect(
            rect,
            CornerRadius::same(9),
            bg,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );

        let top = rect.top() + 18.0;
        let ink = if self.active { p.text_primary } else { p.text_secondary };
        let icon = Rect::from_center_size(pos2(rect.left() + 19.0, top), Vec2::splat(15.0));
        paint_icon(ui.painter(), icon, self.icon, ink);

        let right_color = if self.busy { p.accent } else { p.text_muted };
        let right = ui
            .painter()
            .layout_no_wrap(self.right, font_body(12.0), right_color);
        let right_x = rect.right() - 12.0 - right.size().x;
        paint_left_center(ui, pos2(right_x, top), right);

        let left = rect.left() + 34.0;
        let end = right_x - 8.0;
        let name = elided(ui, self.name, font_semibold(13.0), p.text_primary, end - left);
        let detail_x = left + name.size().x + 7.0;
        paint_left_center(ui, pos2(left, top), name);
        if end - detail_x > 24.0 {
            let detail =
                elided(ui, self.detail, font_body(12.0), p.text_secondary, end - detail_x);
            paint_left_center(ui, pos2(detail_x, top), detail);
        }

        let bottom = Rect::from_min_max(
            pos2(rect.left() + 12.0, rect.bottom() - 16.0),
            pos2(rect.right() - 12.0, rect.bottom() - 11.0),
        );
        if let Some(used) = self.used {
            let color = if used >= 0.95 {
                p.danger
            } else if used >= 0.85 {
                p.warn
            } else {
                p.accent
            };
            let radius = CornerRadius::same(3);
            ui.painter().rect_filled(bottom, radius, p.border);
            let filled = Vec2::new((bottom.width() * used).max(bottom.height()), bottom.height());
            ui.painter()
                .rect_filled(Rect::from_min_size(bottom.min, filled), radius, color);
        } else {
            let path =
                elided_path(ui, &self.tooltip, font_mono(11.0), p.text_muted, bottom.width());
            paint_left_center(ui, bottom.left_center(), path);
        }

        focus_ring(ui, &response, rect, 9);
        response.widget_info(|| {
            let label = format!("{} {}", self.name, self.detail);
            WidgetInfo::selected(WidgetType::SelectableLabel, true, self.active, label)
        });
        response
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text(self.tooltip)
            .clicked()
    }
}

fn render_scanning(ui: &mut egui::Ui, data: &AppData, p: &Palette, actions: &mut Vec<UiAction>) {
    let target = data.disk_scan_target.as_deref().unwrap_or(Path::new(""));
    let key = disk_cache_key(target);
    let expected = data
        .disk_drives
        .iter()
        .find(|d| d.root.to_lowercase() == key)
        .map(|d| d.used_bytes)
        .filter(|&used| used > 0);
    let (bytes, files) = data
        .disk_scan_progress
        .as_ref()
        .map_or((0, 0), |s| (s.bytes, s.files as usize));

    ui.add_space((ui.available_height() * 0.30).max(20.0));
    ui.vertical_centered(|ui| {
        ui.set_max_width(420.0);
        ui.label(
            RichText::new(format!("Mapeando {}", target.display()))
                .font(font_semibold(15.0))
                .color(p.text_primary),
        );
        ui.add_space(8.0);
        let read = if let Some(used) = expected {
            let done = (bytes as f64 / used as f64).clamp(0.01, 0.99) as f32;
            storage_bar(ui, p, done, p.accent, 6.0);
            format!("{} de {}", audit::bytes(bytes.min(used)), audit::bytes(used))
        } else {
            ui.add(egui::Spinner::new().size(18.0).color(p.accent));
            audit::bytes(bytes)
        };
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!("{read}  ·  {}", count_of(files, "arquivo", "arquivos")))
                .font(font_body(13.0))
                .color(p.text_secondary),
        );
        ui.add_space(14.0);
        if secondary_button(ui, p, None, "Cancelar", true).clicked() {
            actions.push(UiAction::CancelDiskScan);
        }
    });
}

/// What every part of the map screen needs to know about the open folder.
struct MapScreen<'a> {
    tree: &'a DiskTree,
    data: &'a AppData,
    folder: NodeId,
    folder_bytes: u64,
    p: &'a Palette,
}

fn render_map_screen(
    ui: &mut egui::Ui,
    tree: &DiskTree,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &mut ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let folder = data.disk_place.folder;
    let Some(node) = tree.node(folder) else {
        return;
    };
    let screen = MapScreen {
        tree,
        data,
        folder,
        folder_bytes: node.bytes.max(1),
        p,
    };

    let popup_open = egui::Popup::is_any_open(ui.ctx());
    let keyboard_free = !ui.ctx().wants_keyboard_input() && !popup_open;
    // Same keys as in Windows Explorer.
    let (go_back, go_up) = ui.input(|i| {
        let key = |alt, key| keyboard_free && i.modifiers.alt == alt && i.key_pressed(key);
        let back = i.pointer.button_pressed(egui::PointerButton::Extra1)
            || key(false, egui::Key::Backspace)
            || key(true, egui::Key::ArrowLeft);
        (back, key(true, egui::Key::ArrowUp))
    });
    if data.modal_open() {
        // The keys belong to the dialog.
    } else if go_back {
        actions.push(UiAction::DiskBack);
    } else if go_up && let Some(parent) = node.parent() {
        actions.push(UiAction::DiskNavigate(parent));
    }

    screen.render_location(ui, node, actions);
    ui.add_space(2.0);

    let body = (ui.available_height() - DETAILS_HEIGHT - 12.0).max(120.0);
    let (list_w, map_w) = split_widths(ui, 0.32, (236.0, 360.0));
    let hovered = inputs.disk_hovered.take();
    ui.horizontal_top(|ui| {
        let column = egui::Layout::top_down(egui::Align::LEFT);
        ui.allocate_ui_with_layout(Vec2::new(list_w, body), column, |ui| {
            screen.render_list(ui, inputs, caches, hovered, actions);
        });
        vertical_split_divider(ui, p, body);
        ui.allocate_ui_with_layout(Vec2::new(map_w, body), column, |ui| {
            if inputs.disk_color_mode == DiskColorMode::ByCategory {
                screen.render_legend(ui, caches);
            }
            screen.render_treemap(ui, inputs, caches, hovered, actions);
        });
    });
    ui.add_space(4.0);
    screen.render_details(ui, inputs, actions);
}

impl MapScreen<'_> {
    /// Path of the open folder on the left and its totals on the right.
    fn render_location(&self, ui: &mut egui::Ui, node: &DiskNode, actions: &mut Vec<UiAction>) {
        let p = self.p;
        hrow(ui, 30.0, |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let previous = self.data.disk_place.previous();
            let back_hint = previous.map_or_else(
                || "Voltar".to_owned(),
                |id| format!("Voltar para {} (Backspace)", self.tree.node_name(id)),
            );
            if icon_button(ui, p, Icon::ArrowLeft, &back_hint, previous.is_some()).clicked() {
                actions.push(UiAction::DiskBack);
            }
            let parent = node.parent();
            let up = icon_button(
                ui,
                p,
                Icon::ArrowUp,
                "Subir uma pasta (Alt+↑)",
                parent.is_some(),
            );
            if up.clicked()
                && let Some(parent) = parent
            {
                actions.push(UiAction::DiskNavigate(parent));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "{}  ·  {}",
                        audit::bytes(node.bytes),
                        count_of(node.files as usize, "arquivo", "arquivos"),
                    ))
                    .font(font_semibold(13.0))
                    .color(p.text_primary),
                );
                if self.folder == 0 {
                    self.render_left_out(ui);
                } else if node.partial() {
                    semantic_badge(ui, None, "Incompleta", p.text_secondary, p.surface_hover)
                        .on_hover_text(
                            "O Windows não deixou ler parte desta pasta, então ela pode ser maior.",
                        );
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    self.render_crumbs(ui, actions);
                });
            });
        });
    }

    /// Space the map cannot show, explained on demand.
    fn render_left_out(&self, ui: &mut egui::Ui) {
        let (tree, p) = (self.tree, self.p);
        let missing = tree.unaccounted_bytes();
        if missing >= 64 * 1024 * 1024 {
            let text = format!("+ {} fora do mapa", audit::bytes(missing));
            semantic_badge(ui, None, &text, p.text_secondary, p.surface_hover).on_hover_text(
                format!(
                    "O Windows informa {} em uso. A diferença são áreas reservadas do sistema e {} que o Rastro não pode ler sem permissão de administrador.",
                    audit::bytes(tree.volume_used_bytes.unwrap_or(0)),
                    count_of(tree.denied_dirs, "pasta", "pastas"),
                ),
            );
        }
        if tree.cloud_only_files > 0 {
            let text = format!("{} na nuvem", audit::bytes(tree.cloud_only_bytes));
            semantic_badge(ui, None, &text, p.text_secondary, p.surface_hover).on_hover_text(
                format!(
                    "{} só na nuvem, sem ocupar espaço neste computador.",
                    count_of(
                        tree.cloud_only_files as usize,
                        "arquivo está",
                        "arquivos estão"
                    ),
                ),
            );
        }
    }

    fn render_crumbs(&self, ui: &mut egui::Ui, actions: &mut Vec<UiAction>) {
        const SEPARATOR: f32 = 14.0;
        let (tree, p) = (self.tree, self.p);
        ui.spacing_mut().item_spacing.x = 0.0;
        let chain = tree.breadcrumb(self.folder);
        let last = chain.len() - 1;
        let mut room = ui.available_width();
        // The folders closest to the open one matter most, so the path is filled from the end.
        let mut crumbs = Vec::new();
        for (pos, &id) in chain.iter().enumerate().rev() {
            let (font, color) = if pos == last {
                (font_semibold(13.0), p.text_primary)
            } else {
                (font_body(13.0), p.text_secondary)
            };
            let galley = elided(ui, tree.node_name(id), font, color, 180.0_f32.min(room - 10.0));
            let width = galley.size().x + 10.0 + SEPARATOR;
            let reserve = if pos > 0 { 24.0 + SEPARATOR } else { 0.0 };
            if pos < last && width + reserve > room {
                break;
            }
            room -= width;
            crumbs.push((pos, id, galley));
        }
        let first = crumbs.last().map_or(0, |(pos, ..)| *pos);
        let hidden = first.checked_sub(1).map(|pos| {
            let galley = elided(ui, "…", font_body(13.0), p.text_secondary, 30.0);
            (pos, chain[pos], galley)
        });
        for (pos, id, galley) in hidden.into_iter().chain(crumbs.into_iter().rev()) {
            let name = tree.node_name(id);
            let current = pos == last;
            let sense = if current { Sense::hover() } else { Sense::click() };
            let (rect, response) =
                ui.allocate_exact_size(Vec2::new(galley.size().x + 10.0, 26.0), sense);
            if !current && response.hovered() {
                ui.painter()
                    .rect_filled(rect, CornerRadius::same(6), p.surface_hover);
            }
            paint_left_center(ui, pos2(rect.left() + 5.0, rect.center().y), galley);
            if current {
                response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, name));
                continue;
            }
            if finish_button(ui, response, rect, 6, true, name)
                .on_hover_text(name)
                .clicked()
            {
                actions.push(UiAction::DiskNavigate(id));
            }
            let (rect, _) = ui.allocate_exact_size(Vec2::new(SEPARATOR, 26.0), Sense::hover());
            let arrow = elided(ui, "›", font_body(13.0), p.text_muted, SEPARATOR);
            paint_left_center(ui, pos2(rect.left() + 4.0, rect.center().y), arrow);
        }
    }

    fn render_list(
        &self,
        ui: &mut egui::Ui,
        inputs: &mut UiInputs,
        caches: &ViewCaches,
        hovered: Option<NodeId>,
        actions: &mut Vec<UiAction>,
    ) {
        let p = self.p;
        segmented_tabs(
            ui,
            p,
            &mut inputs.disk_list_mode,
            &[
                (DiskListMode::Content, "Conteúdo"),
                (DiskListMode::LargestFiles, "Maiores arquivos"),
            ],
        );
        search_input(
            ui,
            p,
            &mut inputs.disk_filter,
            "Filtrar (Ctrl+F)",
            egui::Id::new("disk-map-filter"),
            inputs.focus_search,
        );
        let Some(first) = caches.disk_rows.first() else {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                let text = if inputs.disk_filter.trim().is_empty() {
                    "Pasta vazia"
                } else {
                    "Nada com esse nome"
                };
                muted(ui, p, text);
            });
            return;
        };

        let largest = self.tree.node(first.id).map_or(1, |n| n.bytes.max(1));
        let files_only = inputs.disk_list_mode == DiskListMode::LargestFiles;
        let place = &self.data.disk_place;
        // The map also shows what is inside the rows: point to the row that contains it.
        let row_of = |id: NodeId| if files_only { id } else { place.row_of(self.tree, id) };
        let linked = hovered.map(row_of);
        let selected = place.selected.map(row_of);
        // Each folder has its own scroll position, kept for when the user goes back.
        let list = if files_only { "largest" } else { "content" };
        virtual_rows(
            ui,
            &format!("disk-{list}-{}", self.folder),
            ROW_HEIGHT,
            caches.disk_rows.len(),
            f32::INFINITY,
            |ui, pos| {
                let DiskRow { id, group, depth } = caches.disk_rows[pos];
                let Some(node) = self.tree.node(id) else {
                    return;
                };
                let expandable = !files_only && !self.tree.children_of(id).is_empty();
                let expanded = expandable.then(|| place.is_expanded(id));
                let row = Row {
                    node,
                    depth,
                    expanded,
                    reserve_arrow: !files_only,
                    name: self.tree.node_name(id),
                    color: disk_colors::item(
                        self.data.theme_mode,
                        inputs.disk_color_mode,
                        group,
                        node.kind(),
                    ),
                    bar: (node.bytes as f64 / largest as f64) as f32,
                    share: (!files_only).then(|| self.share(node.bytes)),
                    selected: selected == Some(id),
                    linked: linked == Some(id),
                };
                let (mut response, on_arrow) = row.show(ui, p);
                if files_only {
                    response = response.on_hover_ui(|ui| {
                        ui.label(self.tree.full_path(id).to_string_lossy());
                    });
                }
                if response.hovered() {
                    inputs.disk_hovered = Some(id);
                }
                let enter = response.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if node.is_dir() && (response.double_clicked() || enter) {
                    actions.push(UiAction::DiskNavigate(id));
                } else if response.clicked() || response.secondary_clicked() {
                    actions.push(UiAction::DiskSelect(Some(id)));
                    // An expanded row is collapsed by a click only when it was already selected, so
                    // that choosing it does not hide what is inside.
                    let change = expanded.is_some_and(|open| !open || place.selected == Some(id));
                    if response.clicked() && (change || (on_arrow && expandable)) {
                        actions.push(UiAction::DiskToggle(id));
                    }
                }
                response.context_menu(|ui| self.item_menu(ui, id, actions));
            },
        );
    }

    fn share(&self, bytes: u64) -> String {
        percent(bytes as f64 / self.folder_bytes as f64)
    }

    /// File types inside the open folder, largest first. The last ones are left out when there is
    /// no room for them.
    fn render_legend(&self, ui: &mut egui::Ui, caches: &mut ViewCaches) {
        let key = (self.data.disk_rev, self.folder);
        if caches.kinds_key != key {
            caches.kinds_key = key;
            caches.kinds = self.tree.bytes_by_kind(self.folder);
        }
        let p = self.p;
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::hover());
        let y = rect.center().y;
        let mut x = rect.left() + 1.0;
        for &(kind, bytes) in &caches.kinds {
            let name = elided(ui, kind.short_label(), font_body(12.0), p.text_secondary, 200.0);
            let size = elided(ui, &audit::bytes(bytes), font_semibold(12.0), p.text_primary, 200.0);
            let size_x = x + 15.0 + name.size().x + 5.0;
            let end = size_x + size.size().x;
            if end > rect.right() {
                break;
            }
            let dot = Rect::from_center_size(pos2(x + 5.0, y), Vec2::splat(10.0));
            let color =
                disk_colors::item(self.data.theme_mode, DiskColorMode::ByCategory, 0, kind);
            ui.painter().rect_filled(dot, CornerRadius::same(3), color);
            paint_left_center(ui, pos2(x + 15.0, y), name);
            paint_left_center(ui, pos2(size_x, y), size);
            let item = Rect::from_min_max(pos2(x, rect.top()), pos2(end, rect.bottom()));
            let response =
                ui.interact(item, ui.id().with(("disk-kind", kind as u8)), Sense::hover());
            let text = format!("{}: {}", kind.label(), self.share(bytes));
            response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &text));
            response.on_hover_text(&text);
            x = end + 16.0;
        }
    }

    fn render_treemap(
        &self,
        ui: &mut egui::Ui,
        inputs: &mut UiInputs,
        caches: &mut ViewCaches,
        linked: Option<NodeId>,
        actions: &mut Vec<UiAction>,
    ) {
        let (area, response) = ui.allocate_exact_size(ui.available_size(), Sense::click());
        response.widget_info(|| {
            WidgetInfo::labeled(
                WidgetType::Other,
                true,
                "Mapa da pasta aberta. A lista ao lado tem os mesmos itens.",
            )
        });
        let key = (
            self.data.disk_rev,
            self.folder,
            area.width().round() as i32,
            area.height().round() as i32,
        );
        if caches.treemap_cache_key != key {
            caches.treemap_cache_key = key;
            caches.treemap_rev += 1;
            let bounds = LayoutRect {
                x: 0.0,
                y: 0.0,
                w: area.width(),
                h: area.height(),
            };
            caches.treemap_tiles = disk_map::compute_treemap(self.tree, self.folder, bounds);
            // Names now on screen may need a font that is not loaded yet.
            ui.ctx().request_repaint();
        }
        if caches.treemap_tiles.is_empty() {
            ui.painter().text(
                area.center(),
                egui::Align2::CENTER_CENTER,
                "Nada ocupa espaço nesta pasta",
                font_body(13.0),
                self.p.text_muted,
            );
            return;
        }

        // Inner blocks come after the folder that contains them.
        let under_pointer = response.hover_pos().and_then(|pos| {
            caches
                .treemap_tiles
                .iter()
                .rev()
                .find(|tile| tile_rect(area.min, tile).contains(pos))
        });
        let hovered = under_pointer.and_then(|tile| tile.node_id);
        if hovered.is_some() {
            inputs.disk_hovered = hovered;
        }

        let painter = ui.painter().with_clip_rect(area);
        let mut outlines = Vec::new();
        for tile in &caches.treemap_tiles {
            let rect = tile_rect(area.min, tile).shrink(1.0);
            if rect.width() < 1.0 || rect.height() < 1.0 {
                continue;
            }
            self.paint_tile(ui, &painter, inputs.disk_color_mode, tile, rect);
            if tile.node_id.is_some() {
                if tile.node_id == self.data.disk_place.selected {
                    outlines.push((rect, 2.5_f32));
                } else if tile.node_id == hovered.or(linked) {
                    outlines.push((rect, 1.5_f32));
                }
            }
        }
        // Drawn last so that no neighbor covers part of them.
        for (rect, width) in outlines {
            painter.rect_stroke(
                rect,
                CornerRadius::same(4),
                Stroke::new(width, self.p.text_primary),
                egui::StrokeKind::Inside,
            );
        }

        if response.double_clicked()
            && let Some(id) = hovered
            && let Some(node) = self.tree.node(id)
        {
            if node.is_dir() {
                actions.push(UiAction::DiskNavigate(id));
            } else if let Some(parent) = node.parent().filter(|&parent| parent != self.folder) {
                actions.push(UiAction::DiskNavigate(parent));
                actions.push(UiAction::DiskSelect(Some(id)));
            }
        } else if (response.clicked() || response.secondary_clicked()) && under_pointer.is_some() {
            actions.push(UiAction::DiskSelect(hovered));
        }
        // The click that opens the menu also selects, which only takes effect in the next frame.
        response.context_menu(|ui| match self.data.disk_place.selected.or(hovered) {
            Some(id) => self.item_menu(ui, id, actions),
            None => ui.close(),
        });
        if let Some(tile) = under_pointer
            && !egui::Popup::is_any_open(ui.ctx())
        {
            response
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_ui_at_pointer(|ui| self.tile_tooltip(ui, tile));
        }
    }

    fn tile_tooltip(&self, ui: &mut egui::Ui, tile: &TreemapTile) {
        let p = self.p;
        ui.set_max_width(320.0);
        ui.spacing_mut().item_spacing.y = 3.0;
        let (title, detail) = match tile.node_id.and_then(|id| Some((id, self.tree.node(id)?))) {
            Some((id, node)) => {
                let kind = if node.is_dir() {
                    count_of(node.files as usize, "arquivo", "arquivos")
                } else {
                    node.kind().label().to_owned()
                };
                (self.tree.node_name(id).to_owned(), kind)
            }
            None => (
                count_of(tile.other_count, "item menor", "itens menores"),
                "Pequenos demais para aparecer separados".to_owned(),
            ),
        };
        ui.label(
            RichText::new(title)
                .font(font_semibold(13.0))
                .color(p.text_primary),
        );
        ui.label(
            RichText::new(format!(
                "{}  ·  {}",
                audit::bytes(tile.bytes),
                self.share(tile.bytes)
            ))
            .font(font_body(12.5))
            .color(p.text_primary),
        );
        ui.label(
            RichText::new(detail)
                .font(font_body(12.0))
                .color(p.text_secondary),
        );
    }

    fn paint_tile(
        &self,
        ui: &egui::Ui,
        painter: &egui::Painter,
        colors: DiskColorMode,
        tile: &TreemapTile,
        rect: Rect,
    ) {
        const PAD: f32 = 6.0;
        let mode = self.data.theme_mode;
        let room = rect.width() - 2.0 * PAD;
        let left = rect.left() + PAD;
        let radius = CornerRadius::same(if tile.is_container { 5 } else { 3 });
        let found = tile.node_id.and_then(|id| Some((id, self.tree.node(id)?)));
        let Some((id, node)) = found else {
            painter.rect_filled(rect, radius, disk_colors::rest(mode));
            if room >= 30.0 && rect.height() >= 17.0 {
                let text = format!("+ {}", thousands(tile.other_count));
                let galley = elided(ui, &text, font_body(11.0), self.p.text_secondary, room);
                paint_text(painter, rect, pos2(left, rect.center().y), galley);
            }
            return;
        };

        let name = self.tree.node_name(id);
        let (ink, soft) = disk_colors::inks(mode);
        if tile.is_container {
            let fill = disk_colors::container(mode, colors, tile.group_idx, tile.depth);
            painter.rect_filled(rect, radius, fill);
            let y = rect.top() + CONTAINER_HEADER * 0.5;
            let size = painter.layout_no_wrap(audit::bytes(node.bytes), font_body(11.0), soft);
            let size_w = size.size().x;
            let with_size = room >= size_w + 60.0;
            let name_room = if with_size { room - size_w - 8.0 } else { room };
            let galley = elided(ui, name, font_semibold(11.5), ink, name_room);
            paint_text(painter, rect, pos2(left, y), galley);
            if with_size {
                paint_text(painter, rect, pos2(rect.right() - PAD - size_w, y), size);
            }
            return;
        }

        let fill = disk_colors::item(mode, colors, tile.group_idx, node.kind());
        painter.rect_filled(rect, radius, fill);
        if room < 30.0 || rect.height() < 17.0 {
            return;
        }
        let galley = elided(ui, name, font_semibold(11.5), ink, room);
        if rect.height() < 38.0 {
            paint_text(painter, rect, pos2(left, rect.center().y), galley);
            return;
        }
        paint_text(painter, rect, pos2(left, rect.top() + 13.0), galley);
        let size = painter.layout_no_wrap(audit::bytes(node.bytes), font_body(11.0), soft);
        // A number cut in half would mislead.
        if size.size().x <= room {
            paint_text(painter, rect, pos2(left, rect.top() + 28.0), size);
        }
    }

    /// Bar below the map with the selected item and what can be done with it.
    fn render_details(
        &self,
        ui: &mut egui::Ui,
        inputs: &mut UiInputs,
        actions: &mut Vec<UiAction>,
    ) {
        let p = self.p;
        let (rect, _) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), DETAILS_HEIGHT),
            Sense::hover(),
        );
        ui.painter().rect(
            rect,
            CornerRadius::same(10),
            p.surface,
            Stroke::new(1.0_f32, p.border),
            egui::StrokeKind::Inside,
        );
        let inner = rect.shrink2(Vec2::new(14.0, 8.0));
        let selected = self
            .data
            .disk_place
            .selected
            .and_then(|id| Some((id, self.tree.node(id)?)));
        let Some((id, node)) = selected else {
            let hint = "Clique em um item para ver o que fazer com ele. Dois cliques abrem a pasta.";
            let galley = elided(ui, hint, font_body(13.0), p.text_muted, inner.width());
            paint_left_center(ui, inner.left_center(), galley);
            return;
        };

        let layout = egui::Layout::right_to_left(egui::Align::Center);
        ui.scope_builder(egui::UiBuilder::new().max_rect(inner).layout(layout), |ui| {
            let path = self.tree.full_path(id);
            self.render_fate(ui, id, node, &path, inputs, actions);
            if node.is_dir() && primary_button(ui, p, None, "Entrar", true).clicked() {
                actions.push(UiAction::DiskNavigate(id));
            }
            ui.add_space(2.0);
            if icon_button(ui, p, Icon::FolderOpen, "Abrir no Explorador", true).clicked() {
                actions.push(open_action(node, &path));
            }
            if icon_button(ui, p, Icon::Copy, "Copiar caminho", true).clicked() {
                actions.push(copy_path(ui.ctx(), &path));
            }
            ui.add_space(4.0);
            ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                self.render_summary(ui, id, node, &path);
            });
        });
    }

    fn render_summary(&self, ui: &mut egui::Ui, id: NodeId, node: &DiskNode, path: &Path) {
        let p = self.p;
        ui.spacing_mut().item_spacing.y = 0.0;
        hrow(ui, 24.0, |ui| {
            let icon = if node.is_dir() { Icon::Folder } else { Icon::File };
            draw_icon(ui, icon, 14.0, p.text_secondary);
            let room = ui.available_width();
            let mut meta = format!("{}  ·  {}", audit::bytes(node.bytes), self.share(node.bytes));
            if node.is_dir() && room > 360.0 {
                meta += "  ·  ";
                meta += &count_of(node.files as usize, "arquivo", "arquivos");
            }
            let meta = elided(ui, &meta, font_body(12.5), p.text_secondary, room * 0.6);
            let name = self.tree.node_name(id);
            let name_room = (room - meta.size().x - 12.0).max(40.0);
            let galley = elided(ui, name, font_semibold(13.5), p.text_primary, name_room);
            ui.label(galley).on_hover_text(name);
            ui.label(meta);
        });
        hrow(ui, 20.0, |ui| {
            let path = path.to_string_lossy();
            let room = ui.available_width();
            let galley = elided_path(ui, &path, font_mono(11.5), p.text_muted, room);
            ui.label(galley).on_hover_text(path);
        });
    }

    /// Button or note about removing the selected item.
    fn render_fate(
        &self,
        ui: &mut egui::Ui,
        id: NodeId,
        node: &DiskNode,
        path: &Path,
        inputs: &mut UiInputs,
        actions: &mut Vec<UiAction>,
    ) {
        let p = self.p;
        match self.fate(id, node, path) {
            Fate::Removable => {
                let ready = self.data.can_clean();
                if danger_button(ui, p, Some(Icon::Trash), "Enviar à Lixeira", ready, false)
                    .on_hover_text("Você confere e confirma antes")
                    .clicked()
                {
                    actions.push(recycle_action(node, path));
                }
            }
            Fate::Program(idx) => {
                let program = &self.data.apps[idx];
                if secondary_button(ui, p, Some(Icon::Package), "Ver em Desinstalar", true)
                    .on_hover_text(format!("Faz parte de {}, que está instalado", program.name))
                    .clicked()
                {
                    inputs.program_search.clone_from(&program.name);
                    inputs.program_drive_filter = None;
                    inputs.show_system_components |= program.system_component;
                    actions.push(UiAction::SwitchTab(Tab::Uninstall));
                    actions.push(UiAction::SelectProgram(idx));
                }
            }
            Fate::Protected(reason) => {
                semantic_badge(
                    ui,
                    Some(Icon::ShieldCheck),
                    "Protegido",
                    p.text_secondary,
                    p.surface_hover,
                )
                .on_hover_text(reason);
            }
        }
    }

    /// What may be done with an item. `cleanup` checks everything again before acting.
    fn fate(&self, id: NodeId, node: &DiskNode, path: &Path) -> Fate {
        let path = path.to_string_lossy();
        if id == 0 && path.len() <= 3 {
            return Fate::Protected("É a unidade inteira.".into());
        }
        if let Some(idx) = self.data.program_at(&path) {
            return Fate::Program(idx);
        }
        if let Some(reason) = cleanup::protected_reason(&path, node.is_dir()) {
            return Fate::Protected(reason.into());
        }
        match self.data.programs_inside(&path) {
            0 => Fate::Removable,
            n => Fate::Protected(format!(
                "Contém {}. Remova primeiro em Desinstalar.",
                count_of(n, "programa instalado", "programas instalados")
            )),
        }
    }

    fn item_menu(&self, ui: &mut egui::Ui, id: NodeId, actions: &mut Vec<UiAction>) {
        let Some(node) = self.tree.node(id) else {
            return;
        };
        let p = self.p;
        let path = self.tree.full_path(id);
        ui.set_width(190.0);
        ui.spacing_mut().item_spacing.y = 2.0;
        let entry = |ui: &mut egui::Ui, icon, label| {
            menu_item(ui, Some(icon), label, p.text_primary, p.surface_hover)
        };
        let mut chosen = None;
        if node.is_dir() && entry(ui, Icon::Folder, "Entrar") {
            chosen = Some(UiAction::DiskNavigate(id));
        }
        if entry(ui, Icon::FolderOpen, "Abrir no Explorador") {
            chosen = Some(open_action(node, &path));
        }
        if entry(ui, Icon::Copy, "Copiar caminho") {
            chosen = Some(copy_path(ui.ctx(), &path));
        }
        if self.data.can_clean()
            && matches!(self.fate(id, node, &path), Fate::Removable)
            && menu_item(ui, Some(Icon::Trash), "Enviar à Lixeira", p.danger, p.danger_soft)
        {
            chosen = Some(recycle_action(node, &path));
        }
        if let Some(action) = chosen {
            actions.push(action);
            ui.close();
        }
    }
}

enum Fate {
    Removable,
    /// Belongs to the installed program at this position.
    Program(usize),
    Protected(String),
}

fn recycle_action(node: &DiskNode, path: &Path) -> UiAction {
    UiAction::PrepareCleanup(vec![if node.is_dir() {
        CleanupItemSpec::OrphanFolder(path.to_owned())
    } else {
        CleanupItemSpec::SingleFile(path.to_owned())
    }])
}

fn open_action(node: &DiskNode, path: &Path) -> UiAction {
    let folder = if node.is_dir() { Some(path) } else { path.parent() };
    UiAction::OpenPath(folder.unwrap_or(path).to_owned())
}

fn copy_path(ctx: &egui::Context, path: &Path) -> UiAction {
    ctx.copy_text(path.to_string_lossy().into_owned());
    UiAction::ShowToast("Caminho copiado.".into(), false)
}

/// "61%", "4,6%", "<0,1%".
fn percent(fraction: f64) -> String {
    let value = fraction * 100.0;
    if value >= 10.0 {
        format!("{value:.0}%")
    } else if value >= 0.1 {
        format!("{value:.1}%").replace('.', ",")
    } else if value > 0.0 {
        "<0,1%".into()
    } else {
        "0%".into()
    }
}

struct Row<'a> {
    node: &'a DiskNode,
    name: &'a str,
    /// Number of expanded folders around it.
    depth: usize,
    /// Whether the content is listed below. `None` when there is nothing to list.
    expanded: Option<bool>,
    /// Leaves room for the arrow in rows without one, so that all names line up.
    reserve_arrow: bool,
    color: Color32,
    /// Size compared with the largest row, drawn behind the text.
    bar: f32,
    share: Option<String>,
    selected: bool,
    linked: bool,
}

impl Row<'_> {
    /// Also tells whether the pointer is on the arrow that expands the row.
    fn show(self, ui: &mut egui::Ui, p: &Palette) -> (egui::Response, bool) {
        const INDENT: f32 = 14.0;
        const MAX_INDENT: usize = 6;
        let width = ui.available_width().max(120.0);
        let (rect, response) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::click());
        let radius = CornerRadius::same(6);
        if self.selected || self.linked || response.hovered() {
            let bg = if self.selected { p.surface_active } else { p.surface_hover };
            ui.painter().rect_filled(rect, radius, bg);
        }
        let start = rect.left() + INDENT * self.depth.min(MAX_INDENT) as f32;
        let bar_width = ((rect.right() - start) * self.bar.clamp(0.0, 1.0)).max(5.0);
        let bar = Rect::from_min_size(pos2(start, rect.top()), Vec2::new(bar_width, rect.height()));
        ui.painter()
            .rect_filled(bar, radius, self.color.gamma_multiply(0.55));
        if self.selected {
            ui.painter().rect_stroke(
                rect,
                radius,
                Stroke::new(1.5_f32, p.text_primary),
                egui::StrokeKind::Inside,
            );
        }

        let y = rect.center().y;
        let icon_x = start + if self.reserve_arrow { 28.0 } else { 17.0 };
        let on_arrow = response
            .interact_pointer_pos()
            .is_some_and(|pos| pos.x < icon_x - 8.0);
        if let Some(open) = self.expanded {
            let arrow = Rect::from_center_size(pos2(start + 12.0, y), Vec2::splat(10.0));
            let icon = if open { Icon::ChevronDown } else { Icon::ChevronRight };
            paint_icon(ui.painter(), arrow, icon, p.text_secondary);
        }
        let icon = Rect::from_center_size(pos2(icon_x, y), Vec2::splat(14.0));
        let kind = if self.node.is_dir() { Icon::Folder } else { Icon::File };
        paint_icon(ui.painter(), icon, kind, p.text_primary);

        let mut right = rect.right() - 10.0;
        let size = ui.painter().layout_no_wrap(
            audit::bytes(self.node.bytes),
            font_semibold(12.5),
            p.text_primary,
        );
        let size_w = size.size().x;
        paint_left_center(ui, pos2(right - size_w, y), size);
        // Fixed columns keep the numbers aligned from row to row.
        right -= size_w.max(54.0) + 8.0;
        let left = icon_x + 14.0;
        if let Some(share) = self.share.filter(|_| right - left >= 44.0 + 80.0) {
            let share = ui
                .painter()
                .layout_no_wrap(share, font_body(12.0), p.text_secondary);
            paint_left_center(ui, pos2(right - share.size().x, y), share);
            right -= 44.0;
        }
        let room = (right - left).max(20.0);
        let name = elided(ui, self.name, font_body(13.0), p.text_primary, room);
        let cut = name.elided;
        paint_left_center(ui, pos2(left, y), name);

        focus_ring(ui, &response, rect, 6);
        response.widget_info(|| {
            let state = match self.expanded {
                Some(true) => ", expandida",
                Some(false) => ", recolhida",
                None => "",
            };
            let label = format!("{}, {}{state}", self.name, audit::bytes(self.node.bytes));
            WidgetInfo::selected(WidgetType::SelectableLabel, true, self.selected, label)
        });
        let response = response.on_hover_cursor(CursorIcon::PointingHand);
        let response = if cut {
            response.on_hover_text(self.name)
        } else {
            response
        };
        (response, on_arrow)
    }
}

fn tile_rect(origin: Pos2, tile: &TreemapTile) -> Rect {
    Rect::from_min_size(
        pos2(origin.x + tile.rect.x, origin.y + tile.rect.y),
        Vec2::new(tile.rect.w, tile.rect.h),
    )
}

fn paint_text(painter: &egui::Painter, clip: Rect, left_center: Pos2, galley: Arc<Galley>) {
    let y = (left_center.y - galley.size().y * 0.5).round();
    painter
        .with_clip_rect(clip.intersect(painter.clip_rect()))
        .galley(pos2(left_center.x, y), galley, Color32::PLACEHOLDER);
}
