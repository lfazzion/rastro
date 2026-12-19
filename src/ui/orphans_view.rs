use crate::{
    audit,
    orphans::{Confidence, NameSearchResult, OrphanFolder, OrphanGroup, OrphanReport},
    ui::{
        AppData, CleanupItemSpec, NameSearchSection, OrphanCategoryFilter, OrphanSort,
        OrphansSubmode, UiAction, UiInputs, ViewCaches,
        components::{
            LIST_ROW_HEIGHT, ListRow, baseline_pair, checkbox, danger_button, drive_badge, dropdown, elided,
            disclosure_icon, empty_state, filter_pill, hrow, icon_button, location_badge, path_row,
            primary_button, registry_rows, search_input, secondary_button, segmented_tabs,
            semantic_badge, small_button, split_widths, storage_bar, vertical_split_divider,
            virtual_rows,
        },
        count_of,
        icons::{Icon, draw_icon},
        theme::{Palette, font_body, font_mono, font_semibold},
    },
};
use eframe::egui::{self, CornerRadius, RichText, Stroke, Vec2};

const LIST_FRACTION: f32 = 0.34;
const LIST_RANGE: (f32, f32) = (270.0, 440.0);

pub fn render(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    hrow(ui, 34.0, |ui| {
        ui.label(
            RichText::new("Sobras")
                .font(font_semibold(20.0))
                .color(p.text_primary),
        );
        ui.add_space(10.0);
        segmented_tabs(
            ui,
            p,
            &mut inputs.orphans_submode,
            &[
                (OrphansSubmode::AutoScan, "Varredura"),
                (OrphansSubmode::NameSearch, "Por nome"),
            ],
        );

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if inputs.orphans_submode == OrphansSubmode::AutoScan
                && primary_button(
                    ui,
                    p,
                    Some(Icon::Refresh),
                    "Procurar de novo",
                    !data.busy(),
                )
                .on_hover_text("Refaz a varredura (F5)")
                .clicked()
            {
                actions.push(UiAction::StartOrphanScan);
            }
            if !data.ignored.is_empty()
                && secondary_button(
                    ui,
                    p,
                    Some(Icon::EyeOff),
                    &format!("Ignorados ({})", data.ignored.len()),
                    true,
                )
                .clicked()
            {
                actions.push(UiAction::OpenIgnoredModal);
            }
        });
    });

    ui.add_space(10.0);

    match inputs.orphans_submode {
        OrphansSubmode::AutoScan => render_auto_scan(ui, data, inputs, caches, p, actions),
        OrphansSubmode::NameSearch => render_name_search(ui, data, inputs, p, actions),
    }
}

fn render_auto_scan(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let Some(report) = &data.orphan_report else {
        if data.scan_busy {
            empty_state(
                ui,
                p,
                Icon::Radar,
                "Procurando sobras…",
                "O Rastro compara as pastas deste computador com os programas instalados. Nada é alterado.",
            );
        } else {
            empty_state(
                ui,
                p,
                Icon::Radar,
                "Nenhuma varredura concluída",
                "Use o botão \"Procurar de novo\" para listar pastas de programas que não estão mais instalados.",
            );
        }
        return;
    };

    render_summary(ui, data, report, inputs, caches, p, actions);
    ui.add_space(12.0);

    let protected = report.skipped_installed + report.skipped_system;
    if report.groups.is_empty() {
        empty_state(
            ui,
            p,
            Icon::ShieldCheck,
            "Nenhuma sobra encontrada",
            &format!(
                "{} pertencem a programas instalados ou ao Windows e não são listadas aqui.",
                count_of(protected, "pasta", "pastas")
            ),
        );
        return;
    }

    let (list_w, detail_w) = split_widths(ui, LIST_FRACTION, LIST_RANGE);
    let height = ui.available_height();
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| render_group_list(ui, data, report, inputs, caches, p, actions),
        );
        vertical_split_divider(ui, p, height);
        ui.allocate_ui_with_layout(
            Vec2::new(detail_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| render_group_details(ui, data, report, caches, p, actions),
        );
    });
}

/// Totals, batch actions for the selection and, with more than one disk, a filter per disk.
fn render_summary(
    ui: &mut egui::Ui,
    data: &AppData,
    report: &OrphanReport,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let total_bytes: u64 = report.groups.iter().map(|g| g.total_bytes).sum();
    let folder_count: usize = report.groups.iter().map(|g| g.folders.len()).sum();
    let selected: Vec<&OrphanFolder> = report
        .groups
        .iter()
        .flat_map(|g| &g.folders)
        .filter(|f| data.selected_orphan_folders.contains(&f.path))
        .collect();
    let selected_bytes = selected.iter().map(|f| f.bytes).sum();

    panel(p, egui::Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        hrow(ui, 34.0, |ui| {
            let size = ui.painter().layout_no_wrap(
                audit::bytes(total_bytes),
                font_semibold(17.0),
                p.text_primary,
            );
            let scope = ui.painter().layout_no_wrap(
                format!(
                    "em {} de {}",
                    count_of(folder_count, "pasta", "pastas"),
                    count_of(report.groups.len(), "programa", "programas"),
                ),
                font_body(13.0),
                p.text_secondary,
            );
            baseline_pair(ui, size, scope, 10.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !selected.is_empty() {
                    batch_buttons(
                        ui,
                        p,
                        data,
                        selected.len(),
                        selected_bytes,
                        actions,
                        UiAction::ClearOrphanSelection,
                        || {
                            selected
                                .iter()
                                .map(|f| CleanupItemSpec::OrphanFolder(f.path.clone()))
                                .collect()
                        },
                    );
                } else if !report.stale_programs.is_empty()
                    && secondary_button(
                        ui,
                        p,
                        Some(Icon::Registry),
                        &count_of(
                            report.stale_programs.len(),
                            "cadastro órfão",
                            "cadastros órfãos",
                        ),
                        true,
                    )
                    .on_hover_text(
                        "Programas que ainda constam no Registro, mas cuja pasta não existe mais",
                    )
                    .clicked()
                {
                    actions.push(UiAction::OpenStaleModal);
                }
            });
        });

        if caches.drive_breakdown.len() > 1 {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                let all = inputs.orphan_drive_filter.is_none();
                if filter_pill(ui, p, "Todos os discos", report.groups.len(), all) {
                    inputs.orphan_drive_filter = None;
                }
                for (drive, bytes, groups) in &caches.drive_breakdown {
                    let active = inputs
                        .orphan_drive_filter
                        .as_deref()
                        .is_some_and(|f| f.eq_ignore_ascii_case(drive));
                    let label = format!("{drive}  {}", audit::bytes(*bytes));
                    if filter_pill(ui, p, &label, *groups, active) {
                        inputs.orphan_drive_filter = (!active).then(|| drive.clone());
                    }
                }
            });
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn batch_buttons(
    ui: &mut egui::Ui,
    p: &Palette,
    data: &AppData,
    count: usize,
    bytes: u64,
    actions: &mut Vec<UiAction>,
    clear: UiAction,
    specs: impl FnOnce() -> Vec<CleanupItemSpec>,
) {
    let label = if data.permanent_delete {
        format!("Excluir {count} ({})", audit::bytes(bytes))
    } else {
        format!("Enviar {count} à Lixeira ({})", audit::bytes(bytes))
    };
    if danger_button(ui, p, Some(Icon::Trash), &label, data.can_clean(), true).clicked() {
        actions.push(UiAction::PrepareCleanup(specs()));
    }
    if secondary_button(ui, p, None, "Limpar seleção", true).clicked() {
        actions.push(clear);
    }
}

fn render_group_list(
    ui: &mut egui::Ui,
    data: &AppData,
    report: &OrphanReport,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    search_input(
        ui,
        p,
        &mut inputs.orphan_filter,
        "Filtrar (Ctrl+F)",
        egui::Id::new("orphans-filter-input"),
        inputs.focus_search,
    );
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
        for (category, label) in [
            (OrphanCategoryFilter::All, "Todas"),
            (OrphanCategoryFilter::WithData, "Com dados"),
            (OrphanCategoryFilter::Empty, "Vazias"),
            (OrphanCategoryFilter::Review, "Revisar"),
        ] {
            let count = caches.orphan_counts[category as usize];
            if filter_pill(ui, p, label, count, inputs.orphan_cat == category) {
                inputs.orphan_cat = category;
            }
        }
    });

    hrow(ui, 32.0, |ui| {
        let visible = || {
            caches
                .orphan_indices
                .iter()
                .filter_map(|&idx| report.groups.get(idx))
        };
        let mut all = !caches.orphan_indices.is_empty() && visible().all(|g| all_selected(data, g));
        if checkbox(ui, p, &mut all, "Selecionar tudo").clicked() {
            actions.push(UiAction::SelectAllVisibleOrphans(all));
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            dropdown(
                ui,
                p,
                Icon::Sort,
                "Ordenar a lista",
                &mut inputs.orphan_sort,
                &[
                    (OrphanSort::SizeDesc, "Maiores"),
                    (OrphanSort::RecentDesc, "Recentes"),
                    (OrphanSort::NameAsc, "Nome"),
                ],
            );
        });
    });

    if caches.orphan_indices.is_empty() {
        empty_state(
            ui,
            p,
            Icon::Search,
            "Nada corresponde ao filtro",
            "",
        );
        return;
    }
    virtual_rows(
        ui,
        "orphans-list",
        LIST_ROW_HEIGHT,
        caches.orphan_indices.len(),
        f32::INFINITY,
        |ui, pos| {
            if let Some(group) = report.groups.get(caches.orphan_indices[pos]) {
                render_group_row(ui, group, data, caches, p, actions);
            }
        },
    );
}

fn all_selected(data: &AppData, group: &OrphanGroup) -> bool {
    group
        .folders
        .iter()
        .all(|f| data.selected_orphan_folders.contains(&f.path))
}

fn size_color(bytes: u64, p: &Palette) -> egui::Color32 {
    if bytes == 0 {
        p.text_muted
    } else {
        p.text_primary
    }
}

fn render_group_row(
    ui: &mut egui::Ui,
    group: &OrphanGroup,
    data: &AppData,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let mut drives: Vec<String> = group
        .folders
        .iter()
        .filter_map(|f| audit::drive_label(&f.path))
        .collect();
    drives.sort();
    drives.dedup();
    let place = match group.folders.as_slice() {
        [folder] => folder.location_label.clone(),
        folders => format!("{} pastas", folders.len()),
    };
    let checked = all_selected(data, group);
    let reg_linked = caches
        .correlation
        .orphan_to_reg_count
        .get(&group.key)
        .copied()
        .unwrap_or(0);
    let meta = if reg_linked > 0 {
        format!(
            "{place}  ·  {}  ·  +{reg_linked} reg.",
            audit::format_age(group.last_modified)
        )
    } else {
        format!("{place}  ·  {}", audit::format_age(group.last_modified))
    };

    let response = ListRow {
        title: &group.display_name,
        title_right: Some((
            audit::bytes(group.total_bytes),
            size_color(group.total_bytes, p),
        )),
        badge: (group.confidence == Confidence::Review)
            .then_some(("Revisar", p.warn, p.warn_soft)),
        meta,
        meta_is_path: false,
        meta_right: Some(drives.join(" ")),
        checked: Some(checked),
        active: data.selected_orphan.as_deref() == Some(group.key.as_str()),
    }
    .show(ui, p);
    if response.checkbox_clicked {
        actions.push(UiAction::SelectGroupFolders(group.key.clone(), !checked));
    } else if response.clicked {
        actions.push(UiAction::SelectOrphanGroup(group.key.clone()));
    }
}

fn render_group_details(
    ui: &mut egui::Ui,
    data: &AppData,
    report: &OrphanReport,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let Some(group) = data
        .selected_orphan
        .as_ref()
        .and_then(|key| report.groups.iter().find(|g| &g.key == key))
    else {
        empty_state(
            ui,
            p,
            Icon::Folder,
            "Selecione um item da lista",
            "O conteúdo das pastas aparece aqui.",
        );
        return;
    };

    detail_scroll(ui, "orphan-details", |ui| {
        let badge = match group.confidence {
            Confidence::Likely => (Icon::Check, "Provável sobra", p.accent, p.accent_soft),
            Confidence::Review if group.total_saves > 0 => {
                (Icon::Save, "Contém saves", p.warn, p.warn_soft)
            }
            Confidence::Review => (Icon::AlertTriangle, "Revisar", p.warn, p.warn_soft),
        };
        panel(p, egui::Margin::same(16)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            detail_title(
                ui,
                p,
                &group.display_name,
                Some(badge),
                (group.total_bytes, group.total_files, group.last_modified),
            );
            let reason_color = if group.confidence == Confidence::Review {
                p.warn
            } else {
                p.text_secondary
            };
            ui.label(
                RichText::new(&group.reason)
                    .font(font_body(13.0))
                    .color(reason_color),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let label = if data.permanent_delete {
                    match group.folders.len() {
                        1 => "Excluir pasta".to_owned(),
                        n => format!("Excluir {n} pastas"),
                    }
                } else {
                    match group.folders.len() {
                        1 => "Enviar à Lixeira".to_owned(),
                        n => format!("Enviar {n} pastas à Lixeira"),
                    }
                };
                if danger_button(ui, p, Some(Icon::Trash), &label, data.can_clean(), false)
                    .clicked()
                {
                    actions.push(UiAction::PrepareCleanup(
                        group
                            .folders
                            .iter()
                            .map(|f| CleanupItemSpec::OrphanFolder(f.path.clone()))
                            .collect(),
                    ));
                }
                if secondary_button(ui, p, Some(Icon::EyeOff), "Ignorar", !data.busy())
                    .on_hover_text("Não mostrar mais este item nas próximas varreduras")
                    .clicked()
                {
                    actions.push(UiAction::IgnoreOrphan(group.key.clone()));
                }
            });

            if let Some(&reg_count) = caches.correlation.orphan_to_reg_count.get(&group.key)
                && reg_count > 0
                && let Some(origin_key) = caches.correlation.orphan_to_reg_origin.get(&group.key)
            {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(p.accent_soft)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        hrow(ui, 24.0, |ui| {
                            draw_icon(ui, Icon::Registry, 14.0, p.accent);
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if small_button(ui, p, "Ver no Registro").clicked() {
                                        actions.push(UiAction::JumpToRegistryForOrigin(
                                            origin_key.clone(),
                                        ));
                                    }
                                    ui.with_layout(
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            let msg = if reg_count == 1 {
                                                "Também há 1 referência no Registro ligada a este programa.".to_owned()
                                            } else {
                                                format!(
                                                    "Também há {} referências no Registro ligadas a este programa.",
                                                    audit::thousands(reg_count)
                                                )
                                            };
                                            let g = elided(
                                                ui,
                                                &msg,
                                                font_body(12.5),
                                                p.text_primary,
                                                ui.available_width(),
                                            );
                                            ui.label(g).on_hover_text(msg);
                                        },
                                    );
                                },
                            );
                        });
                    });
            }
        });

        let several = group.folders.len() > 1;
        for folder in &group.folders {
            ui.add_space(2.0);
            render_folder_card(ui, folder, data, several, p, actions);
        }

        if !report.issues.is_empty() {
            egui::CollapsingHeader::new(
                RichText::new(format!("Avisos da varredura ({})", report.issues.len()))
                    .font(font_body(12.0))
                    .color(p.text_muted),
            )
            .icon(disclosure_icon)
            .show(ui, |ui| {
                for issue in &report.issues {
                    ui.label(
                        RichText::new(issue)
                            .font(font_mono(12.0))
                            .color(p.text_muted),
                    );
                }
            });
        }
    });
}

fn panel(p: &Palette, margin: egui::Margin) -> egui::Frame {
    crate::ui::components::card(p, margin)
}

fn detail_scroll(ui: &mut egui::Ui, id: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            add_contents(ui);
        });
}

/// Name with an optional badge, then size, file count and last change on their own line.
fn detail_title(
    ui: &mut egui::Ui,
    p: &Palette,
    name: &str,
    badge: Option<(Icon, &str, egui::Color32, egui::Color32)>,
    (bytes, files, last_modified): (u64, usize, u64),
) {
    hrow(ui, 26.0, |ui| {
        let reserve = if badge.is_some() { 160.0 } else { 0.0 };
        let title = elided(
            ui,
            name,
            font_semibold(18.0),
            p.text_primary,
            ui.available_width() - reserve,
        );
        ui.label(title).on_hover_text(name);
        if let Some((icon, text, fg, bg)) = badge {
            semantic_badge(ui, Some(icon), text, fg, bg);
        }
    });
    ui.label(
        RichText::new(format!(
            "{}  ·  {}  ·  modificado {}",
            audit::bytes(bytes),
            count_of(files, "arquivo", "arquivos"),
            audit::format_age(last_modified)
        ))
        .font(font_body(13.0))
        .color(p.text_secondary),
    );
}

/// `selectable` adds the checkbox and the folder's own button, for groups with several folders.
fn render_folder_card(
    ui: &mut egui::Ui,
    folder: &OrphanFolder,
    data: &AppData,
    selectable: bool,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let checked = selectable && data.selected_orphan_folders.contains(&folder.path);
    let mut frame = panel(p, egui::Margin::same(14));
    if checked {
        frame = frame.stroke(Stroke::new(1.0_f32, p.accent));
    }
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        hrow(ui, 28.0, |ui| {
            if selectable {
                let mut value = checked;
                if checkbox(ui, p, &mut value, "").clicked() {
                    actions.push(UiAction::ToggleSelectOrphanFolder(folder.path.clone()));
                }
            }
            if let Some(drive) = audit::drive_label(&folder.path) {
                drive_badge(ui, p, &drive);
            }
            location_badge(ui, p, &folder.location_label);
            if selectable && folder.saves > 0 {
                semantic_badge(ui, Some(Icon::Save), "Saves", p.warn, p.warn_soft);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if selectable {
                    let tip = if data.permanent_delete {
                        "Excluir só esta pasta"
                    } else {
                        "Enviar só esta pasta à Lixeira"
                    };
                    if icon_button(ui, p, Icon::Trash, tip, data.can_clean())
                        .clicked()
                    {
                        actions.push(UiAction::PrepareCleanup(vec![
                            CleanupItemSpec::OrphanFolder(folder.path.clone()),
                        ]));
                    }
                    ui.label(
                        RichText::new(audit::bytes(folder.bytes))
                            .font(font_body(12.0))
                            .color(size_color(folder.bytes, p)),
                    );
                }
            });
        });

        let full_path = folder.path.to_string_lossy();
        let (copied, open) = path_row(ui, p, &full_path, true);
        if copied {
            actions.push(UiAction::ShowToast("Caminho copiado.".into(), false));
        }
        if open {
            actions.push(UiAction::OpenPath(folder.path.clone()));
        }
        ui.separator();
        render_preview(ui, folder, p);
    });
}

fn render_preview(ui: &mut egui::Ui, folder: &OrphanFolder, p: &Palette) {
    if folder.preview.is_empty() {
        ui.label(
            RichText::new("Pasta vazia")
                .font(font_body(13.0))
                .color(p.text_muted),
        );
        return;
    }
    ui.label(
        RichText::new("Maiores itens")
            .font(font_body(12.0))
            .color(p.text_muted),
    );
    let total = folder
        .bytes
        .max(folder.preview.iter().map(|e| e.bytes).sum::<u64>())
        .max(1);
    ui.spacing_mut().item_spacing.y = 4.0;
    for item in &folder.preview {
        hrow(ui, 22.0, |ui| {
            let (icon, color) = match (item.has_saves, item.is_dir) {
                (true, _) => (Icon::Save, p.warn),
                (false, true) => (Icon::Folder, p.text_muted),
                (false, false) => (Icon::File, p.text_muted),
            };
            draw_icon(ui, icon, 13.0, color);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(70.0, 22.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        ui.set_min_width(70.0);
                        ui.label(
                            RichText::new(audit::bytes(item.bytes))
                                .font(font_body(12.0))
                                .color(p.text_secondary),
                        );
                    },
                );
                let share = (item.bytes as f64 / total as f64).clamp(0.0, 1.0) as f32;
                let pct = (share * 100.0).round() as u32;
                ui.allocate_ui_with_layout(
                    Vec2::new(90.0, 22.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| storage_bar(ui, p, share, color, 4.0),
                )
                .response
                .on_hover_text(format!("{pct}% desta pasta"));
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let suffix = if item.is_dir && item.files > 0 {
                        format!("   {}", count_of(item.files, "arquivo", "arquivos"))
                    } else {
                        String::new()
                    };
                    let suffix = elided(ui, &suffix, font_body(12.0), p.text_muted, 140.0);
                    let name = elided(
                        ui,
                        &item.name,
                        font_body(13.0),
                        p.text_primary,
                        ui.available_width() - suffix.size().x - 10.0,
                    );
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(name).on_hover_text(&item.name);
                    ui.label(suffix);
                });
            });
        });
    }
}

fn render_name_search(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let can_search = !data.busy() && audit::normalized(&inputs.name_query).len() >= 3;
    hrow(ui, 34.0, |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            checkbox(
                ui,
                p,
                &mut inputs.name_search_registry,
                "Incluir o Registro",
            )
            .on_hover_text("Procura também em HKCU\\Software, somente para consulta");
            let clicked =
                primary_button(ui, p, Some(Icon::Search), "Buscar", can_search).clicked();
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let field = search_input(
                    ui,
                    p,
                    &mut inputs.name_query,
                    "Nome do programa já desinstalado",
                    egui::Id::new("name-search-input"),
                    inputs.focus_search,
                );
                let submitted =
                    field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if can_search && (clicked || submitted) {
                    actions.push(UiAction::StartNameSearch);
                }
            });
        });
    });

    let Some(result) = &data.name_search_result else {
        empty_state(
            ui,
            p,
            Icon::Search,
            "Procure pelo nome do programa",
            "Digite pelo menos 3 letras. A busca olha AppData, ProgramData, Arquivos de Programas, Documentos, Downloads e Área de Trabalho.",
        );
        return;
    };
    if result.folders.is_empty() && result.loose_files.is_empty() && result.registry.is_empty() {
        empty_state(
            ui,
            p,
            Icon::Search,
            &format!("Nada encontrado para \"{}\"", result.query),
            "Tente uma parte menor do nome ou o nome do fabricante.",
        );
        return;
    }

    ui.add_space(4.0);
    render_name_summary(ui, data, result, inputs, p, actions);
    ui.add_space(8.0);

    match inputs.name_search_section {
        NameSearchSection::Folders => render_name_folders(ui, data, result, inputs, p, actions),
        NameSearchSection::Files => render_name_files(ui, data, result, p, actions),
        NameSearchSection::Registry => {
            render_name_registry(ui, result, result.registry_searched, p, actions);
        }
    }
}

fn render_name_summary(
    ui: &mut egui::Ui,
    data: &AppData,
    result: &NameSearchResult,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let folders: Vec<_> = result
        .folders
        .iter()
        .filter(|f| data.selected_name_folders.contains(&f.path))
        .collect();
    let files: Vec<_> = result
        .loose_files
        .iter()
        .filter(|f| data.selected_name_files.contains(&f.path))
        .collect();
    let count = folders.len() + files.len();

    hrow(ui, 34.0, |ui| {
        for (section, label, total) in [
            (NameSearchSection::Folders, "Pastas", result.folders.len()),
            (
                NameSearchSection::Files,
                "Arquivos",
                result.loose_files.len(),
            ),
            (
                NameSearchSection::Registry,
                "Registro",
                result.registry.len(),
            ),
        ] {
            if filter_pill(ui, p, label, total, inputs.name_search_section == section) {
                inputs.name_search_section = section;
            }
        }
        if !result.issues.is_empty() {
            semantic_badge(
                ui,
                Some(Icon::AlertTriangle),
                &count_of(result.issues.len(), "aviso", "avisos"),
                p.warn,
                p.warn_soft,
            )
            .on_hover_text(result.issues.join("\n"));
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if count > 0 {
                let bytes = folders.iter().map(|f| f.bytes).sum::<u64>()
                    + files.iter().map(|f| f.bytes).sum::<u64>();
                batch_buttons(
                    ui,
                    p,
                    data,
                    count,
                    bytes,
                    actions,
                    UiAction::ClearNameSearchSelection,
                    || {
                        let folders = folders
                            .iter()
                            .map(|f| CleanupItemSpec::OrphanFolder(f.path.clone()));
                        let files = files
                            .iter()
                            .map(|f| CleanupItemSpec::SingleFile(f.path.clone()));
                        folders.chain(files).collect()
                    },
                );
            }
        });
    });
}

fn folder_name(folder: &OrphanFolder) -> String {
    folder.path.file_name().map_or_else(
        || folder.path.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn render_name_folders(
    ui: &mut egui::Ui,
    data: &AppData,
    result: &NameSearchResult,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let current = inputs
        .selected_name_folder
        .as_ref()
        .and_then(|path| result.folders.iter().find(|f| &f.path == path))
        .or(result.folders.first());
    let Some(current) = current else {
        empty_state(ui, p, Icon::Folder, "Nenhuma pasta com esse nome", "");
        return;
    };

    let (list_w, detail_w) = split_widths(ui, LIST_FRACTION, LIST_RANGE);
    let height = ui.available_height();
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                let mut all = result
                    .folders
                    .iter()
                    .all(|f| data.selected_name_folders.contains(&f.path));
                if checkbox(ui, p, &mut all, "Selecionar tudo").clicked() {
                    actions.push(UiAction::SelectAllNameFolders(all));
                }
                virtual_rows(
                    ui,
                    "name-folders-list",
                    LIST_ROW_HEIGHT,
                    result.folders.len(),
                    f32::INFINITY,
                    |ui, pos| {
                        let folder = &result.folders[pos];
                        let badge = if folder.maybe_installed {
                            Some(("Em uso?", p.warn, p.warn_soft))
                        } else if folder.saves > 0 {
                            Some(("Saves", p.warn, p.warn_soft))
                        } else {
                            None
                        };
                        let response = ListRow {
                            title: &folder_name(folder),
                            title_right: Some((
                                audit::bytes(folder.bytes),
                                size_color(folder.bytes, p),
                            )),
                            badge,
                            meta: format!(
                                "{}  ·  {}",
                                folder.location_label,
                                audit::format_age(folder.last_modified)
                            ),
                            meta_is_path: false,
                            meta_right: audit::drive_label(&folder.path),
                            checked: Some(data.selected_name_folders.contains(&folder.path)),
                            active: folder.path == current.path,
                        }
                        .show(ui, p);
                        if response.checkbox_clicked {
                            actions.push(UiAction::ToggleSelectNameFolder(folder.path.clone()));
                        } else if response.clicked {
                            inputs.selected_name_folder = Some(folder.path.clone());
                        }
                    },
                );
            },
        );
        vertical_split_divider(ui, p, height);
        ui.allocate_ui_with_layout(
            Vec2::new(detail_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                detail_scroll(ui, "name-folder-details", |ui| {
                    render_name_folder_details(ui, current, data, p, actions);
                });
            },
        );
    });
}

fn render_name_folder_details(
    ui: &mut egui::Ui,
    folder: &OrphanFolder,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let badge = if folder.maybe_installed {
        Some((Icon::AlertTriangle, "Em uso?", p.warn, p.warn_soft))
    } else if folder.saves > 0 {
        Some((Icon::Save, "Contém saves", p.warn, p.warn_soft))
    } else {
        None
    };
    panel(p, egui::Margin::same(16)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        detail_title(
            ui,
            p,
            &folder_name(folder),
            badge,
            (folder.bytes, folder.files, folder.last_modified),
        );
        if folder.maybe_installed {
            ui.label(
                RichText::new(
                    "O nome coincide com um programa instalado. Confirme antes de remover.",
                )
                .font(font_body(13.0))
                .color(p.warn),
            );
        }
        ui.add_space(8.0);
        if danger_button(
            ui,
            p,
            Some(Icon::Trash),
            if data.permanent_delete {
                "Excluir pasta"
            } else {
                "Enviar à Lixeira"
            },
            data.can_clean(),
            false,
        )
        .clicked()
        {
            actions.push(UiAction::PrepareCleanup(vec![
                CleanupItemSpec::OrphanFolder(folder.path.clone()),
            ]));
        }
    });
    ui.add_space(2.0);
    render_folder_card(ui, folder, data, false, p, actions);
}

fn render_name_files(
    ui: &mut egui::Ui,
    data: &AppData,
    result: &NameSearchResult,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    if result.loose_files.is_empty() {
        empty_state(
            ui,
            p,
            Icon::File,
            "Nenhum arquivo avulso com esse nome",
            "",
        );
        return;
    }
    let mut all = result
        .loose_files
        .iter()
        .all(|f| data.selected_name_files.contains(&f.path));
    if checkbox(ui, p, &mut all, "Selecionar tudo").clicked() {
        actions.push(UiAction::SelectAllNameFiles(all));
    }
    virtual_rows(
        ui,
        "name-files-list",
        LIST_ROW_HEIGHT,
        result.loose_files.len(),
        f32::INFINITY,
        |ui, pos| {
            let file = &result.loose_files[pos];
            hrow(ui, LIST_ROW_HEIGHT, |ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(12.0);
                    if icon_button(
                        ui,
                        p,
                        Icon::Trash,
                        if data.permanent_delete {
                            "Excluir arquivo"
                        } else {
                            "Enviar à Lixeira"
                        },
                        data.can_clean(),
                    )
                    .clicked()
                    {
                        actions.push(UiAction::PrepareCleanup(vec![
                            CleanupItemSpec::SingleFile(file.path.clone()),
                        ]));
                    }
                    if icon_button(ui, p, Icon::FolderOpen, "Abrir a pasta do arquivo", true)
                        .clicked()
                        && let Some(parent) = file.path.parent()
                    {
                        actions.push(UiAction::OpenPath(parent.to_path_buf()));
                    }
                    ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                        let name = file.path.file_name().unwrap_or_default();
                        let response = ListRow {
                            title: &name.to_string_lossy(),
                            title_right: Some((audit::bytes(file.bytes), p.text_primary)),
                            badge: None,
                            meta: file.path.to_string_lossy().into_owned(),
                            meta_is_path: true,
                            meta_right: Some(audit::format_age(file.last_modified)),
                            checked: Some(data.selected_name_files.contains(&file.path)),
                            active: false,
                        }
                        .show(ui, p);
                        if response.clicked || response.checkbox_clicked {
                            actions.push(UiAction::ToggleSelectLooseFile(file.path.clone()));
                        }
                    });
                });
            });
        },
    );
}

fn render_name_registry(
    ui: &mut egui::Ui,
    result: &NameSearchResult,
    searched: bool,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    if result.registry.is_empty() {
        let (title, detail) = if searched {
            ("Nenhuma referência em HKCU\\Software", "")
        } else {
            (
                "O Registro não foi pesquisado",
                "Marque \"Incluir o Registro\" e busque de novo.",
            )
        };
        empty_state(ui, p, Icon::Registry, title, detail);
        return;
    }
    hrow(ui, 34.0, |ui| {
        ui.label(
            RichText::new("Somente consulta: a busca por nome não altera o Registro. Para limpar referências mortas com backup, use a aba Registro.")
                .font(font_body(12.5))
                .color(p.text_secondary),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            for (icon, label, copy_only) in [
                (Icon::Download, "Exportar .reg", false),
                (Icon::Copy, "Copiar lista", true),
            ] {
                if secondary_button(ui, p, Some(icon), label, true).clicked() {
                    actions.push(UiAction::ExportRegistry {
                        title: result.query.clone(),
                        is_name_search: true,
                        copy_only,
                    });
                }
            }
        });
    });
    panel(p, egui::Margin::same(8)).show(ui, |ui| {
        let copied = registry_rows(
            ui,
            p,
            "name-registry-list",
            result.registry.len(),
            f32::INFINITY,
            |pos| &result.registry[pos],
        );
        if copied {
            actions.push(UiAction::ShowToast("Chave copiada.".into(), false));
        }
    });
}
