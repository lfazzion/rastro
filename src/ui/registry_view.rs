use crate::{
    audit,
    registry::{
        DeadRegistryItem, RegistryAuditReport, RegistryCategory, RegistryHive, RegistryTargetKind,
    },
    ui::{
        AppData, RegistryGroupMode, RegistryHiveFilter, RegistrySubmode, UiAction, UiInputs,
        ViewCaches,
        components::{
            LIST_ROW_HEIGHT, ListRow, checkbox, danger_button, elided, elided_path, empty_state,
            filter_pill, hrow, icon_button, paint_checkbox, paint_left_center, primary_button,
            registry_rows, search_input, secondary_button, segmented_tabs, semantic_badge,
            small_button, split_widths, vertical_split_divider, virtual_rows,
        },
        count_of,
        icons::{Icon, draw_icon, paint_icon},
        motion,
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
            RichText::new("Registro")
                .font(font_semibold(20.0))
                .color(p.text_primary),
        );
        ui.add_space(10.0);
        segmented_tabs(
            ui,
            p,
            &mut inputs.registry_submode,
            &[
                (RegistrySubmode::DeadRefs, "Referências mortas"),
                (RegistrySubmode::NameLookup, "Buscar por nome"),
            ],
        );

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if inputs.registry_submode == RegistrySubmode::DeadRefs {
                if data.registry_scan_busy {
                    if secondary_button(ui, p, Some(Icon::Close), "Cancelar", true).clicked() {
                        actions.push(UiAction::CancelRegistryScan);
                    }
                } else if primary_button(
                    ui,
                    p,
                    Some(Icon::Refresh),
                    "Analisar de novo",
                    !data.registry_mutate_busy && !data.cleanup_busy,
                )
                .on_hover_text("Reanalisa as 8 categorias do Registro (F5)")
                .clicked()
                {
                    actions.push(UiAction::StartRegistryScan);
                }
            }

            let backups_label = if data.registry_backups.is_empty() {
                "Backups".to_owned()
            } else {
                format!("Backups ({})", data.registry_backups.len())
            };
            if secondary_button(ui, p, Some(Icon::Undo), &backups_label, true)
                .on_hover_text("Gerenciar backups automáticos do Registro (HKCU e HKLM) e restaurar em 1 clique")
                .clicked()
            {
                actions.push(UiAction::OpenRegistryBackupsModal);
            }

            if !data.registry_ignored.is_empty()
                && secondary_button(
                    ui,
                    p,
                    Some(Icon::EyeOff),
                    &format!("Ignorados ({})", data.registry_ignored.len()),
                    true,
                )
                .clicked()
            {
                actions.push(UiAction::OpenRegistryIgnoredModal);
            }
        });
    });

    ui.add_space(10.0);

    match inputs.registry_submode {
        RegistrySubmode::DeadRefs => render_dead_refs(ui, data, inputs, caches, p, actions),
        RegistrySubmode::NameLookup => render_name_lookup(ui, data, inputs, p, actions),
    }
}

fn render_dead_refs(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let Some(report) = &data.registry_report else {
        if data.registry_scan_busy {
            let detail = if data.registry_progress.is_empty() {
                "Verificando referências mortas em HKCU e HKLM (somente leitura)…"
            } else {
                &data.registry_progress
            };
            empty_state(
                ui,
                p,
                Icon::Registry,
                "Analisando o Registro…",
                detail,
            );
        } else {
            empty_state(
                ui,
                p,
                Icon::Registry,
                "Nenhuma análise do Registro concluída",
                "Clique em \"Analisar de novo\" para localizar referências a arquivos que já não existem em discos fixos.",
            );
        }
        return;
    };

    render_summary(ui, data, report, inputs, p, actions);
    ui.add_space(12.0);

    if report.items.is_empty() {
        empty_state(
            ui,
            p,
            Icon::ShieldCheck,
            "Nenhuma referência morta encontrada",
            "Todas as entradas verificadas em discos fixos apontam para arquivos existentes ou pertencem ao Windows.",
        );
        return;
    }

    let (list_w, detail_w) = split_widths(ui, LIST_FRACTION, LIST_RANGE);
    let height = ui.available_height();
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| render_left_list(ui, data, report, inputs, caches, p, actions),
        );
        vertical_split_divider(ui, p, height);
        ui.allocate_ui_with_layout(
            Vec2::new(detail_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| render_right_details(ui, data, report, inputs, caches, p, actions),
        );
    });
}

fn render_summary(
    ui: &mut egui::Ui,
    data: &AppData,
    report: &RegistryAuditReport,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let hkcu_total = report
        .items
        .iter()
        .filter(|i| i.hive == RegistryHive::Hkcu)
        .count();
    let hklm_total = report.hklm_count();
    let sec_count = report.security_alert_count();
    let selected_count = data.selected_registry_ids.len();
    let selected_has_hklm = selected_count > 0
        && report.items.iter().any(|i| {
            i.hive == RegistryHive::Hklm && data.selected_registry_ids.contains(&i.id)
        });
    let needle = inputs.registry_filter.trim().to_lowercase();

    panel(p, egui::Margin::symmetric(16, 12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        hrow(ui, 34.0, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if selected_count > 0 {
                    let (btn_icon, clean_label, tip) = if selected_has_hklm {
                        (
                            Icon::ShieldCheck,
                            format!("Limpar {} (Admin)", audit::thousands(selected_count)),
                            "Salva backup completo antes de pedir permissão de Administrador (UAC) apenas para as chaves do sistema (HKLM)",
                        )
                    } else {
                        (
                            Icon::Trash,
                            format!("Limpar {} do usuário", audit::thousands(selected_count)),
                            "Salva backup automático (.reg + restauração em 1 clique) antes de limpar em HKCU, sem precisar de Admin",
                        )
                    };
                    if danger_button(
                        ui,
                        p,
                        Some(btn_icon),
                        &clean_label,
                        !data.registry_mutate_busy && !data.cleanup_busy,
                        true,
                    )
                    .on_hover_text(tip)
                    .clicked()
                    {
                        actions.push(UiAction::RequestCleanRegistryHkcu(
                            data.selected_registry_ids.iter().cloned().collect(),
                        ));
                    }
                    if secondary_button(ui, p, None, "Limpar seleção", true).clicked() {
                        actions.push(UiAction::ClearRegistrySelection);
                    }
                } else {
                    if secondary_button(
                        ui,
                        p,
                        Some(Icon::Download),
                        "Exportar .reg",
                        !report.items.is_empty(),
                    )
                    .on_hover_text("Salva um relatório comentado .reg para revisão no regedit")
                    .clicked()
                    {
                        actions.push(UiAction::ExportDeadRegistry {
                            title: "Referencias mortas".to_owned(),
                            item_ids: None,
                            copy_only: false,
                        });
                    }
                    let selectable_for_filter: Vec<String> = report
                        .items
                        .iter()
                        .filter(|i| {
                            i.can_clean()
                                && matches_hive_filter(i, inputs.registry_hive_filter)
                                && matches_text_filter(i, &needle)
                        })
                        .map(|i| i.id.clone())
                        .collect();
                    if !selectable_for_filter.is_empty()
                        && secondary_button(
                            ui,
                            p,
                            Some(Icon::Check),
                            &format!("Selecionar {}", selectable_for_filter.len()),
                            true,
                        )
                        .clicked()
                    {
                        actions.push(UiAction::SelectRegistryItems(selectable_for_filter, true));
                    }
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(count_of(
                            report.items.len(),
                            "referência morta",
                            "referências mortas",
                        ))
                        .font(font_semibold(15.0))
                        .color(p.text_primary),
                    );
                    if sec_count > 0 {
                        ui.add_space(4.0);
                        semantic_badge(
                            ui,
                            Some(Icon::AlertTriangle),
                            &count_of(sec_count, "alerta IFEO", "alertas IFEO"),
                            p.danger,
                            p.danger_soft,
                        );
                    }
                });
            });
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            segmented_tabs(
                ui,
                p,
                &mut inputs.registry_group_mode,
                &[
                    (RegistryGroupMode::ByOrigin, "Por programa"),
                    (RegistryGroupMode::ByCategory, "Por categoria"),
                ],
            );
            ui.add_space(4.0);
            for (hive_filter, label, count) in [
                (RegistryHiveFilter::All, "Todos", report.items.len()),
                (RegistryHiveFilter::HkcuOnly, "Usuário", hkcu_total),
                (RegistryHiveFilter::HklmOnly, "Sistema (Admin)", hklm_total),
            ] {
                if filter_pill(ui, p, label, count, inputs.registry_hive_filter == hive_filter) {
                    inputs.registry_hive_filter = hive_filter;
                }
            }
            let mut meta = format!("Verificado em {} ms", report.elapsed_ms);
            if report.skipped_removable > 0 {
                meta.push_str(&format!(
                    "  ·  {} em unidades removíveis",
                    report.skipped_removable
                ));
            }
            if report.skipped_excluded > 0 {
                meta.push_str(&format!("  ·  {} protegidas", report.skipped_excluded));
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(meta)
                    .font(font_body(11.5))
                    .color(p.text_muted),
            );
        });
    });
}

fn render_left_list(
    ui: &mut egui::Ui,
    data: &AppData,
    report: &RegistryAuditReport,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    match inputs.registry_group_mode {
        RegistryGroupMode::ByOrigin => {
            search_input(
                ui,
                p,
                &mut inputs.registry_filter,
                "Filtrar programa, chave ou caminho (Ctrl+F)",
                egui::Id::new("registry-filter-input"),
                inputs.focus_search,
            );
            ui.add_space(6.0);
            if caches.reg_filtered_origin_indices.is_empty() {
                empty_state(ui, p, Icon::Search, "Nada corresponde ao filtro", "");
                return;
            }
            virtual_rows(
                ui,
                "registry-origin-list",
                LIST_ROW_HEIGHT,
                caches.reg_filtered_origin_indices.len(),
                f32::INFINITY,
                |ui, pos| {
                    let Some(group) = caches
                        .reg_origin_groups
                        .get(caches.reg_filtered_origin_indices[pos])
                    else {
                        return;
                    };
                    let visible_items: Vec<&DeadRegistryItem> = group
                        .item_indices
                        .iter()
                        .filter_map(|&idx| report.items.get(idx))
                        .filter(|item| matches_hive_filter(item, inputs.registry_hive_filter))
                        .collect();
                    let cleanable_ids: Vec<&str> = visible_items
                        .iter()
                        .filter(|i| i.can_clean())
                        .map(|i| i.id.as_str())
                        .collect();
                    let checked = if cleanable_ids.is_empty() {
                        None
                    } else {
                        Some(
                            cleanable_ids
                                .iter()
                                .all(|id| data.selected_registry_ids.contains(*id)),
                        )
                    };

                    let vis_hkcu = visible_items
                        .iter()
                        .filter(|i| i.hive == RegistryHive::Hkcu)
                        .count();
                    let vis_hklm = visible_items
                        .iter()
                        .filter(|i| i.hive == RegistryHive::Hklm)
                        .count();
                    let vis_hklm_clean = visible_items.iter().filter(|i| i.safe_to_clean_hklm).count();
                    let vis_has_sec = visible_items
                        .iter()
                        .any(|i| i.category.is_security_alert());

                    let badge = if vis_has_sec {
                        Some(("IFEO", p.danger, p.danger_soft))
                    } else if caches
                        .correlation
                        .reg_origin_to_orphan
                        .contains_key(&group.origin_key)
                    {
                        Some(("Sobras", p.accent, p.accent_soft))
                    } else if vis_hkcu == 0 && vis_hklm_clean > 0 {
                        Some(("Admin", p.info, p.info_soft))
                    } else {
                        None
                    };

                    let meta = match (vis_hkcu, vis_hklm) {
                        (u, 0) => format!("{u} usuário"),
                        (0, m) if vis_hklm_clean > 0 => format!("{m} sistema (Admin)"),
                        (0, m) => format!("{m} sistema (consulta)"),
                        (u, m) => format!("{u} usuário  ·  {m} sistema"),
                    };

                    let response = ListRow {
                        title: &group.origin_name,
                        title_right: Some((
                            audit::thousands(visible_items.len()),
                            p.text_primary,
                        )),
                        badge,
                        meta,
                        meta_is_path: false,
                        meta_right: None,
                        checked,
                        active: data.registry_selected_origin.as_deref()
                            == Some(group.origin_key.as_str()),
                    }
                    .show(ui, p);

                    if response.checkbox_clicked
                        && let Some(was_checked) = checked
                    {
                        actions.push(UiAction::SelectRegistryItems(
                            cleanable_ids.into_iter().map(str::to_owned).collect(),
                            !was_checked,
                        ));
                    } else if response.clicked {
                        actions.push(UiAction::SelectRegistryOrigin(group.origin_key.clone()));
                    }
                },
            );
        }
        RegistryGroupMode::ByCategory => {
            search_input(
                ui,
                p,
                &mut inputs.registry_filter,
                "Filtrar itens da categoria (Ctrl+F)",
                egui::Id::new("registry-cat-filter-input"),
                inputs.focus_search,
            );
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .id_salt("registry-cat-list")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for &cat in RegistryCategory::ALL {
                        let cat_items: Vec<&DeadRegistryItem> = report
                            .items
                            .iter()
                            .filter(|i| {
                                i.category == cat
                                    && matches_hive_filter(i, inputs.registry_hive_filter)
                            })
                            .collect();
                        let total = cat_items.len();
                        let hkcu_n = cat_items
                            .iter()
                            .filter(|i| i.hive == RegistryHive::Hkcu)
                            .count();
                        let hklm_clean_n = cat_items.iter().filter(|i| i.safe_to_clean_hklm).count();
                        let hklm_n = cat_items
                            .iter()
                            .filter(|i| i.hive == RegistryHive::Hklm)
                            .count();
                        let badge = if cat.is_security_alert() && total > 0 {
                            Some(("Alerta", p.danger, p.danger_soft))
                        } else if total > 0 && hkcu_n == 0 && hklm_clean_n > 0 {
                            Some(("Admin", p.info, p.info_soft))
                        } else if total > 0 && hkcu_n == 0 {
                            Some(("Consulta", p.text_secondary, p.input_bg))
                        } else {
                            None
                        };
                        let meta = if total == 0 {
                            "Nenhum item".to_owned()
                        } else if hklm_n == 0 {
                            format!("{hkcu_n} usuário")
                        } else if hkcu_n == 0 && hklm_clean_n > 0 {
                            format!("{hklm_n} sistema (Admin)")
                        } else if hkcu_n == 0 {
                            format!("{hklm_n} sistema (consulta)")
                        } else {
                            format!("{hkcu_n} usuário  ·  {hklm_n} sistema")
                        };
                        let count_color = if total == 0 {
                            p.text_muted
                        } else if cat.is_security_alert() {
                            p.danger
                        } else {
                            p.text_primary
                        };
                        let response = ListRow {
                            title: cat.label(),
                            title_right: Some((audit::thousands(total), count_color)),
                            badge,
                            meta,
                            meta_is_path: false,
                            meta_right: None,
                            checked: None,
                            active: data.registry_selected_category == cat,
                        }
                        .show(ui, p);
                        if response.clicked {
                            actions.push(UiAction::SelectRegistryCategory(cat));
                        }
                    }
                });
        }
    }
}

fn render_right_details(
    ui: &mut egui::Ui,
    data: &AppData,
    report: &RegistryAuditReport,
    inputs: &UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let needle = inputs.registry_filter.trim().to_lowercase();

    let (title, subtitle, items, correlated_orphan) = match inputs.registry_group_mode {
        RegistryGroupMode::ByOrigin => {
            let Some(origin_key) = &data.registry_selected_origin else {
                empty_state(
                    ui,
                    p,
                    Icon::Registry,
                    "Selecione um programa na lista",
                    "As chaves e valores órfãos do Registro aparecem aqui com prova do arquivo ausente.",
                );
                return;
            };
            let Some(group) = caches
                .reg_origin_groups
                .iter()
                .find(|g| &g.origin_key == origin_key)
            else {
                empty_state(
                    ui,
                    p,
                    Icon::Registry,
                    "Selecione um programa na lista",
                    "",
                );
                return;
            };
            let list: Vec<&DeadRegistryItem> = group
                .item_indices
                .iter()
                .filter_map(|&idx| report.items.get(idx))
                .filter(|item| matches_hive_filter(item, inputs.registry_hive_filter))
                .collect();
            let corr = caches
                .correlation
                .reg_origin_to_orphan
                .get(&group.origin_key)
                .cloned();
            let sub = format!(
                "{} no Registro agrupadas por esta origem",
                count_of(list.len(), "referência", "referências")
            );
            (group.origin_name.clone(), sub, list, corr)
        }
        RegistryGroupMode::ByCategory => {
            let cat = data.registry_selected_category;
            let list: Vec<&DeadRegistryItem> = report
                .items
                .iter()
                .filter(|item| {
                    item.category == cat
                        && matches_hive_filter(item, inputs.registry_hive_filter)
                        && (needle.is_empty()
                            || item.path.to_lowercase().contains(&needle)
                            || item.value_name.to_lowercase().contains(&needle)
                            || item.missing_target.to_lowercase().contains(&needle)
                            || item.origin_name.to_lowercase().contains(&needle))
                })
                .collect();
            (
                cat.label().to_owned(),
                cat.description().to_owned(),
                list,
                None,
            )
        }
    };

    let cleanable_in_view: Vec<String> = items
        .iter()
        .filter(|i| i.can_clean())
        .map(|i| i.id.clone())
        .collect();
    let view_has_hklm = items.iter().any(|i| i.safe_to_clean_hklm);
    let all_view_selected = !cleanable_in_view.is_empty()
        && cleanable_in_view
            .iter()
            .all(|id| data.selected_registry_ids.contains(id));

    // Top detail header card
    panel(p, egui::Margin::same(14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let wide_header = ui.available_width() >= 460.0;
        let render_header_actions = |ui: &mut egui::Ui, actions: &mut Vec<UiAction>| {
            if !items.is_empty()
                && secondary_button(ui, p, Some(Icon::Download), "Exportar .reg", true)
                    .on_hover_text("Exporta apenas os itens visíveis deste grupo")
                    .clicked()
            {
                actions.push(UiAction::ExportDeadRegistry {
                    title: title.clone(),
                    item_ids: Some(items.iter().map(|i| i.id.clone()).collect()),
                    copy_only: false,
                });
            }
            if !cleanable_in_view.is_empty() {
                let (btn_icon, clean_btn, tip) = if view_has_hklm {
                    (
                        Icon::ShieldCheck,
                        format!("Limpar {} (Admin)", cleanable_in_view.len()),
                        "Salva backup automático e solicita Administrador (UAC) apenas para as chaves de sistema (HKLM)",
                    )
                } else {
                    (
                        Icon::Trash,
                        format!("Limpar {} do usuário", cleanable_in_view.len()),
                        "Salva backup automático e limpa em HKCU sem precisar de Administrador",
                    )
                };
                if danger_button(
                    ui,
                    p,
                    Some(btn_icon),
                    &clean_btn,
                    !data.registry_mutate_busy && !data.cleanup_busy,
                    false,
                )
                .on_hover_text(tip)
                .clicked()
                {
                    actions.push(UiAction::RequestCleanRegistryHkcu(
                        cleanable_in_view.clone(),
                    ));
                }
            }
        };
        if wide_header {
            hrow(ui, 34.0, |ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    render_header_actions(ui, actions);
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        let title_galley = elided(
                            ui,
                            &title,
                            font_semibold(17.0),
                            p.text_primary,
                            ui.available_width().max(24.0),
                        );
                        ui.label(title_galley).on_hover_text(&title);
                    });
                });
            });
        } else {
            let title_galley = elided(
                ui,
                &title,
                font_semibold(17.0),
                p.text_primary,
                ui.available_width().max(40.0),
            );
            ui.label(title_galley).on_hover_text(&title);
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                render_header_actions(ui, actions);
            });
        }

        ui.label(
            RichText::new(&subtitle)
                .font(font_body(12.5))
                .color(p.text_secondary),
        );

        // Unified Sobras <-> Registro correlation banner
        if let Some((orphan_key, folder_count, total_bytes)) = correlated_orphan {
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(p.accent_soft)
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    hrow(ui, 28.0, |ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if small_button(ui, p, "Ver em Sobras").clicked() {
                                actions.push(UiAction::JumpToOrphanGroup(orphan_key));
                            }
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                draw_icon(ui, Icon::Radar, 14.0, p.accent);
                                let banner = format!(
                                    "Também há {} no disco ({}) ligada a este programa.",
                                    count_of(folder_count, "pasta órfã", "pastas órfãs"),
                                    audit::bytes(total_bytes),
                                );
                                let galley = elided(
                                    ui,
                                    &banner,
                                    font_body(12.5),
                                    p.text_primary,
                                    ui.available_width().max(80.0),
                                );
                                ui.label(galley).on_hover_text(&banner);
                            });
                        });
                    });
                });
        }

        if !cleanable_in_view.is_empty() {
            ui.add_space(6.0);
            let mut sel = all_view_selected;
            if checkbox(
                ui,
                p,
                &mut sel,
                &format!(
                    "Selecionar {} neste grupo",
                    count_of(cleanable_in_view.len(), "limpável", "limpáveis")
                ),
            )
            .clicked()
            {
                actions.push(UiAction::SelectRegistryItems(cleanable_in_view, sel));
            }
        }
    });

    ui.add_space(8.0);

    if items.is_empty() {
        empty_state(
            ui,
            p,
            Icon::ShieldCheck,
            "Nenhum item neste filtro",
            "Ajuste o filtro HKCU/HKLM ou o texto de busca para ver outros itens.",
        );
        return;
    }

    // Virtualized item cards (each card allocates exact CARD_HEIGHT so scrolling stays exact).
    const CARD_HEIGHT: f32 = 82.0;
    virtual_rows(
        ui,
        "registry-detail-items",
        CARD_HEIGHT,
        items.len(),
        f32::INFINITY,
        |ui, pos| {
            if let Some(item) = items.get(pos) {
                render_dead_item_card(ui, item, data, p, CARD_HEIGHT, actions);
            }
        },
    );
}

/// Pill painted at `left`, vertically centered on `y`; returns where it ends.
fn paint_pill(
    ui: &egui::Ui,
    left: f32,
    y: f32,
    icon: Option<Icon>,
    text: &str,
    fg: egui::Color32,
    bg: egui::Color32,
) -> f32 {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font_semibold(11.0), fg);
    let icon_width = if icon.is_some() { 15.0 } else { 0.0 };
    let rect = egui::Rect::from_min_size(
        egui::pos2(left, y - 10.0),
        Vec2::new(galley.size().x + icon_width + 16.0, 20.0),
    );
    ui.painter().rect_filled(rect, CornerRadius::same(10), bg);
    let mut x = rect.left() + 8.0;
    if let Some(icon) = icon {
        paint_icon(
            ui.painter(),
            egui::Rect::from_center_size(egui::pos2(x + 5.5, y), Vec2::splat(11.0)),
            icon,
            fg,
        );
        x += icon_width;
    }
    paint_left_center(ui, egui::pos2(x, y), galley);
    rect.right()
}

/// One dead reference. Clicking the card selects it; the buttons on the right act on it alone.
fn render_dead_item_card(
    ui: &mut egui::Ui,
    item: &DeadRegistryItem,
    data: &AppData,
    p: &Palette,
    card_height: f32,
    actions: &mut Vec<UiAction>,
) {
    let checked = data.selected_registry_ids.contains(&item.id);
    let alert = item.category.is_security_alert();
    let can_clean = item.can_clean();
    let width = ui.available_width();
    let (slot, response) = ui.allocate_exact_size(
        Vec2::new(width, card_height),
        if can_clean {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let rect = slot.with_max_y(slot.bottom() - 6.0);

    let hover = motion::hover(ui.ctx(), response.id, response.hovered());
    let fill = if checked {
        motion::mix(p.surface, p.accent, 0.06)
    } else {
        motion::mix(p.surface, p.surface_hover, hover * 0.7)
    };
    let border = if alert {
        p.danger
    } else if checked {
        p.accent.gamma_multiply(0.7)
    } else {
        p.border
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(12),
        fill,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );

    let line1 = rect.top() + 22.0;
    let line2 = rect.top() + 44.0;
    let line3 = rect.bottom() - 15.0;
    let text_left = rect.left() + 42.0;

    if can_clean {
        let check = egui::Rect::from_center_size(
            egui::pos2(rect.left() + 21.0, line1),
            Vec2::splat(16.0),
        );
        paint_checkbox(
            ui,
            p,
            egui::Id::new(("registry-item-check", &item.id)),
            check,
            checked,
            response.hovered(),
        );
    } else {
        // Nothing to select: a lock says why, and keeps the text aligned with the other cards.
        paint_icon(
            ui.painter(),
            egui::Rect::from_center_size(egui::pos2(rect.left() + 21.0, line1), Vec2::splat(14.0)),
            Icon::ShieldCheck,
            p.text_muted,
        );
    }

    // Buttons first, so the text knows how much room is left on the first line.
    let strip = egui::Rect::from_min_max(
        egui::pos2(rect.right() - 104.0, line1 - 14.0),
        egui::pos2(rect.right() - 8.0, line1 + 14.0),
    );
    // A child that does not take space in the list: `scope_builder` would move the list's cursor
    // back up to the strip, and the next card would be drawn over this one.
    let mut strip_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(strip)
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
    );
    {
        let ui = &mut strip_ui;
        {
            ui.spacing_mut().item_spacing.x = 2.0;
            if icon_button(
                ui,
                p,
                Icon::EyeOff,
                "Ignorar esta entrada nas próximas análises",
                true,
            )
            .clicked()
            {
                actions.push(UiAction::IgnoreRegistryItem(item.id.clone()));
            }
            if icon_button(ui, p, Icon::Copy, "Copiar a chave do Registro", true).clicked() {
                ui.ctx().copy_text(item.path.clone());
                actions.push(UiAction::ShowToast("Chave copiada.".into(), false));
            }
            if can_clean {
                let tip = if item.safe_to_clean_hklm {
                    "Limpar só este item (salva um backup antes e pede permissão de administrador)"
                } else {
                    "Limpar só este item (salva um backup antes)"
                };
                if icon_button(
                    ui,
                    p,
                    Icon::Trash,
                    tip,
                    !data.registry_mutate_busy && !data.cleanup_busy,
                )
                .clicked()
                {
                    actions.push(UiAction::RequestCleanRegistryHkcu(vec![item.id.clone()]));
                }
            }
        }
    }

    // Line 1: where it lives and what kind of reference it is.
    let (scope_icon, scope, fg, bg) = if alert {
        (Some(Icon::AlertTriangle), "Alerta IFEO", p.danger, p.danger_soft)
    } else if item.safe_to_clean_hkcu {
        (None, "Usuário", p.accent, p.accent_soft)
    } else if item.safe_to_clean_hklm {
        (Some(Icon::ShieldCheck), "Sistema · Admin", p.info, p.info_soft)
    } else {
        (None, "Sistema · só consulta", p.text_secondary, p.surface_hover)
    };
    let after_pill = paint_pill(ui, text_left, line1, scope_icon, scope, fg, bg);
    let kind = match item.target_kind {
        RegistryTargetKind::WholeKey => "chave",
        RegistryTargetKind::SingleValue(_) => "valor",
    };
    let category = format!("{}  ·  {kind}", item.category.label());
    let category = elided(
        ui,
        &category,
        font_body(12.0),
        p.text_muted,
        (strip.left() - after_pill - 18.0).max(0.0),
    );
    paint_left_center(ui, egui::pos2(after_pill + 10.0, line1), category);

    // Line 2: the key itself; both ends stay visible, the end names the value.
    let key_display = if item.value_name.is_empty() {
        item.path.clone()
    } else {
        format!("{}  →  {}", item.path, item.value_name)
    };
    let full_width = rect.right() - 14.0 - text_left;
    let key = elided_path(ui, &key_display, font_mono(11.5), p.text_primary, full_width);
    paint_left_center(ui, egui::pos2(text_left, line2), key);

    // Line 3: why it is dead.
    let proof = format!("{}  ·  {}", item.reason, item.missing_target);
    let proof_galley = elided(
        ui,
        &proof,
        font_body(12.0),
        if alert { p.danger } else { p.text_secondary },
        full_width,
    );
    paint_left_center(ui, egui::pos2(text_left, line3), proof_galley);

    let response = response.on_hover_text(format!("{key_display}\n{proof}"));
    if can_clean {
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, checked, &key_display)
        });
        if response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            actions.push(UiAction::ToggleSelectRegistryItem(item.id.clone()));
        }
    }
}

fn render_name_lookup(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    panel(p, egui::Margin::same(14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            RichText::new("Consulte qualquer programa ou chave em HKCU, HKLM (64/32 bits), Services, Firewall, App Paths e COM (somente leitura).")
                .font(font_body(12.5))
                .color(p.text_secondary),
        );
        ui.add_space(8.0);
        hrow(ui, 34.0, |ui| {
            let query_short = inputs.registry_lookup_query.trim().chars().count() < 3;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if data.registry_lookup_busy {
                    if secondary_button(ui, p, Some(Icon::Close), "Cancelar", true).clicked() {
                        actions.push(UiAction::CancelRegistryLookup);
                    }
                } else if primary_button(
                    ui,
                    p,
                    Some(Icon::Search),
                    "Consultar",
                    !query_short,
                )
                .clicked()
                {
                    actions.push(UiAction::StartRegistryLookup);
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let resp = search_input(
                        ui,
                        p,
                        &mut inputs.registry_lookup_query,
                        "Nome do programa ou fabricante (mín. 3 letras)",
                        egui::Id::new("registry-lookup-input"),
                        inputs.focus_search,
                    );
                    if resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        && !query_short
                        && !data.registry_lookup_busy
                    {
                        actions.push(UiAction::StartRegistryLookup);
                    }
                });
            });
        });
    });

    ui.add_space(12.0);

    if data.registry_lookup_busy {
        empty_state(
            ui,
            p,
            Icon::Search,
            "Consultando hives do Registro…",
            "Varrendo HKCU, HKLM, COM, Firewall, Serviços e App Paths em modo somente leitura.",
        );
        return;
    }

    let Some((query, entries)) = &data.registry_lookup_results else {
        empty_state(
            ui,
            p,
            Icon::Registry,
            "Consulta por nome no Registro",
            "Digite o nome de um programa (ex.: Discord, Steam, Riot) para ver todas as referências confirmadas ou para revisão.",
        );
        return;
    };

    if entries.is_empty() {
        empty_state(
            ui,
            p,
            Icon::ShieldCheck,
            &format!("Nenhuma referência encontrada para \"{query}\""),
            "Tente outro nome, fabricante ou abreviação.",
        );
        return;
    }

    let confirmed = entries.iter().filter(|e| e.confirmed).count();
    let review = entries.len().saturating_sub(confirmed);
    panel(p, egui::Margin::same(14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        hrow(ui, 34.0, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if secondary_button(ui, p, Some(Icon::Download), "Exportar .reg", true).clicked() {
                    actions.push(UiAction::ExportRegistryLookup { copy_only: false });
                }
                if secondary_button(ui, p, Some(Icon::Copy), "Copiar relatório", true).clicked() {
                    actions.push(UiAction::ExportRegistryLookup { copy_only: true });
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let heading = format!(
                        "\"{query}\"  ·  {}",
                        count_of(entries.len(), "referência", "referências")
                    );
                    let galley = elided(
                        ui,
                        &heading,
                        font_semibold(15.0),
                        p.text_primary,
                        (ui.available_width() - 210.0).max(90.0),
                    );
                    ui.label(galley).on_hover_text(&heading);
                    semantic_badge(
                        ui,
                        Some(Icon::Check),
                        &count_of(confirmed, "confirmada", "confirmadas"),
                        p.accent,
                        p.accent_soft,
                    );
                    if review > 0 {
                        semantic_badge(
                            ui,
                            Some(Icon::AlertTriangle),
                            &format!("{review} para revisar"),
                            p.warn,
                            p.warn_soft,
                        );
                    }
                });
            });
        });
        ui.add_space(8.0);
        if registry_rows(
            ui,
            p,
            "registry-lookup-rows",
            entries.len(),
            ui.available_height().max(240.0),
            |pos| &entries[pos],
        ) {
            actions.push(UiAction::ShowToast("Chave copiada.".into(), false));
        }
    });
}

fn matches_hive_filter(item: &DeadRegistryItem, filter: RegistryHiveFilter) -> bool {
    match filter {
        RegistryHiveFilter::All => true,
        RegistryHiveFilter::HkcuOnly => item.hive == RegistryHive::Hkcu,
        RegistryHiveFilter::HklmOnly => item.hive == RegistryHive::Hklm,
    }
}

fn matches_text_filter(item: &DeadRegistryItem, needle: &str) -> bool {
    needle.is_empty()
        || item.origin_name.to_lowercase().contains(needle)
        || item.path.to_lowercase().contains(needle)
        || item.value_name.to_lowercase().contains(needle)
        || item.missing_target.to_lowercase().contains(needle)
}

fn panel(p: &Palette, margin: egui::Margin) -> egui::Frame {
    crate::ui::components::card(p, margin)
}
