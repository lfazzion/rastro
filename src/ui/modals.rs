use crate::{
    audit,
    ui::{
        AppData, PreparedBatch, UiAction, UiInputs,
        components::{
            checkbox, danger_button, elided, elided_path, finish_button, hrow, icon_button,
            search_input,
            secondary_button, segmented_tabs, semantic_badge, toggle_switch,
        },
        count_of,
        icons::{Icon, draw_icon},
        motion,
        theme::{Palette, ThemeMode, font_body, font_mono, font_semibold},
    },
};
use eframe::egui::{self, CornerRadius, RichText, Stroke};

pub fn render_all(
    ctx: &egui::Context,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    if let Some(batch) = &data.confirmation {
        render_cleanup(ctx, batch, data, inputs, p, actions);
    } else if data.pending_registry_clean.is_some() {
        render_clean_registry_hkcu(ctx, data, p, actions);
    } else if data.pending_inventory_delete.is_some() {
        render_delete_inventory(ctx, data, p, actions);
    } else if data.show_settings_modal {
        render_settings(ctx, data, inputs, p, actions);
    } else if data.show_registry_backups_modal {
        render_registry_backups(ctx, data, p, actions);
    } else if data.show_registry_ignored_modal {
        render_registry_ignored(ctx, data, inputs, p, actions);
    } else if data.show_ignored_modal {
        render_ignored(ctx, data, inputs, p, actions);
    } else if data.show_stale_modal {
        render_stale(ctx, data, p, actions);
    }
}

fn modal(
    ctx: &egui::Context,
    p: &Palette,
    id: &str,
    width: f32,
    icon: (Icon, egui::Color32),
    title: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    sheet(ctx, p, id, width, Some(icon), title, false, add_contents);
}

/// Dialog over a dimmed window. It fades in in place (egui fades the whole layer), without
/// sliding, like the rest of the app's transitions. A `closable` one has a close button in the
/// corner and also closes on a click outside it; returns whether either happened.
#[allow(clippy::too_many_arguments)]
fn sheet(
    ctx: &egui::Context,
    p: &Palette,
    id: &str,
    width: f32,
    icon: Option<(Icon, egui::Color32)>,
    title: &str,
    closable: bool,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> bool {
    let mut close = false;
    let shown = egui::Modal::new(egui::Id::new(id))
        .backdrop_color(p.backdrop)
        .frame(
            egui::Frame::new()
                .fill(p.surface_raised)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(16))
                .shadow(p.float_shadow())
                .inner_margin(egui::Margin::same(24)),
        )
        .show(ctx, |ui| {
            ui.set_width(width);
            hrow(ui, 28.0, |ui| {
                if let Some((icon, color)) = icon {
                    draw_icon(ui, icon, 18.0, color);
                    ui.add_space(4.0);
                }
                ui.label(
                    RichText::new(title)
                        .font(font_semibold(18.0))
                        .color(p.text_primary),
                );
                if closable {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        close = icon_button(ui, p, Icon::Close, "Fechar", true).clicked();
                    });
                }
            });
            ui.add_space(8.0);
            add_contents(ui);
        });
    closable && (close || shown.backdrop_response.clicked())
}

fn paragraph(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).font(font_body(13.0)).color(color));
}

fn row_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.input_bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(12, 8))
}

/// Buttons aligned to the right; the first one drawn is the rightmost.
fn footer(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(10.0);
    hrow(ui, 34.0, |ui| {
        ui.with_layout(
            egui::Layout::right_to_left(egui::Align::Center),
            add_buttons,
        );
    });
}

fn render_cleanup(
    ctx: &egui::Context,
    batch: &PreparedBatch,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let permanent = data.permanent_delete;
    let title = if permanent {
        match batch.targets.as_slice() {
            [target] if target.is_file() => "Excluir este arquivo permanentemente?".to_owned(),
            [_] => "Excluir esta pasta permanentemente?".to_owned(),
            targets => format!("Excluir {} itens permanentemente?", targets.len()),
        }
    } else {
        match batch.targets.as_slice() {
            [target] if target.is_file() => "Enviar este arquivo à Lixeira?".to_owned(),
            [_] => "Enviar esta pasta à Lixeira?".to_owned(),
            targets => format!("Enviar {} itens à Lixeira?", targets.len()),
        }
    };
    modal(
        ctx,
        p,
        "confirm-cleanup",
        600.0,
        (Icon::Trash, p.danger),
        &title,
        |ui| {
            let subtitle = if permanent {
                format!(
                    "Tem certeza que deseja excluir de maneira irreversível? {} em {}.",
                    audit::bytes(batch.total_bytes),
                    count_of(batch.total_files, "arquivo", "arquivos"),
                )
            } else {
                format!(
                    "{} em {}. Você pode restaurar tudo pela Lixeira enquanto ela não for esvaziada.",
                    audit::bytes(batch.total_bytes),
                    count_of(batch.total_files, "arquivo", "arquivos"),
                )
            };
            paragraph(ui, &subtitle, p.text_secondary);
            if permanent {
                ui.add_space(4.0);
                egui::Frame::new()
                    .fill(p.danger_soft)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        let inner_w = ui.available_width();
                        ui.set_width(inner_w);
                        ui.horizontal_top(|ui| {
                            draw_icon(ui, Icon::AlertTriangle, 15.0, p.danger);
                            ui.vertical(|ui| {
                                ui.set_width((inner_w - 24.0).max(180.0));
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(
                                            "Exclusão permanente ativada: os itens não vão para a Lixeira e não poderão ser recuperados depois.",
                                        )
                                        .font(font_body(12.0))
                                        .color(p.danger),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                    });
            }
            ui.add_space(4.0);

            egui::ScrollArea::vertical()
                .id_salt("confirm-targets")
                .max_height(230.0)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for target in &batch.targets {
                        let plan = target.plan();
                        row_frame(p).show(ui, |ui| {
                            hrow(ui, 22.0, |ui| {
                                let icon = if target.is_file() {
                                    Icon::File
                                } else {
                                    Icon::Folder
                                };
                                draw_icon(ui, icon, 13.5, p.text_muted);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(audit::bytes(plan.bytes))
                                                .font(font_body(12.0))
                                                .color(p.text_secondary),
                                        );
                                        if plan.saves > 0 {
                                            semantic_badge(
                                                ui,
                                                Some(Icon::Save),
                                                &count_of(plan.saves, "save", "saves"),
                                                p.warn,
                                                p.warn_soft,
                                            );
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| path_label(ui, p, &plan.path.to_string_lossy()),
                                        );
                                    },
                                );
                            });
                        });
                    }
                });

            if !batch.skipped_errors.is_empty() {
                ui.add_space(4.0);
                paragraph(
                    ui,
                    &format!(
                        "{} por segurança:",
                        count_of(
                            batch.skipped_errors.len(),
                            "item foi bloqueado",
                            "itens foram bloqueados"
                        )
                    ),
                    p.warn,
                );
                egui::ScrollArea::vertical()
                    .id_salt("confirm-skipped")
                    .max_height(110.0)
                    .show(ui, |ui| {
                        for (path, error) in &batch.skipped_errors {
                            path_label(ui, p, &path.to_string_lossy());
                            ui.label(
                                RichText::new(error)
                                    .font(font_body(12.0))
                                    .color(p.text_secondary),
                            );
                        }
                    });
            }

            if batch.total_saves > 0 {
                ui.add_space(4.0);
                egui::Frame::new()
                    .fill(p.warn_soft)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            draw_icon(ui, Icon::AlertTriangle, 16.0, p.warn);
                            paragraph(
                                ui,
                                &format!(
                                    "A seleção inclui {} de jogo salvo ou replay.",
                                    count_of(batch.total_saves, "arquivo", "arquivos")
                                ),
                                p.warn,
                            );
                        });
                        checkbox(
                            ui,
                            p,
                            &mut inputs.accept_saves,
                            "Quero remover também os saves e replays",
                        );
                    });
            }

            footer(ui, |ui| {
                let confirmed = batch.total_saves == 0 || inputs.accept_saves;
                let confirm_label = if permanent {
                    "Confirmar exclusão permanente"
                } else {
                    "Enviar à Lixeira"
                };
                if danger_button(
                    ui,
                    p,
                    Some(Icon::Trash),
                    confirm_label,
                    confirmed,
                    true,
                )
                .clicked()
                {
                    actions.push(UiAction::ConfirmCleanup);
                }
                if secondary_button(ui, p, None, "Cancelar", true).clicked() {
                    actions.push(UiAction::DismissCleanupModal);
                }
            });
        },
    );
}

fn path_label(ui: &mut egui::Ui, p: &Palette, path: &str) {
    let galley = elided_path(
        ui,
        path,
        font_mono(12.0),
        p.text_primary,
        ui.available_width(),
    );
    ui.label(galley).on_hover_text(path);
}

fn render_ignored(
    ctx: &egui::Context,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    modal(
        ctx,
        p,
        "ignored",
        480.0,
        (Icon::EyeOff, p.text_secondary),
        &format!("Itens ignorados ({})", data.ignored.len()),
        |ui| {
            paragraph(
                ui,
                "Estes nomes não aparecem na varredura automática.",
                p.text_secondary,
            );
            search_input(
                ui,
                p,
                &mut inputs.ignored_search,
                "Filtrar",
                egui::Id::new("ignored-search"),
                false,
            );
            let needle = audit::normalized(&inputs.ignored_search);
            egui::ScrollArea::vertical()
                .id_salt("ignored-list")
                .max_height(280.0)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    let mut any = false;
                    for key in data.ignored.iter().filter(|key| key.contains(&needle)) {
                        any = true;
                        row_frame(p).show(ui, |ui| {
                            hrow(ui, 32.0, |ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if secondary_button(
                                            ui,
                                            p,
                                            Some(Icon::Undo),
                                            "Mostrar de novo",
                                            true,
                                        )
                                        .clicked()
                                        {
                                            actions.push(UiAction::RestoreIgnored(key.clone()));
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let name = elided(
                                                    ui,
                                                    key,
                                                    font_body(13.0),
                                                    p.text_primary,
                                                    ui.available_width(),
                                                );
                                                ui.label(name);
                                            },
                                        );
                                    },
                                );
                            });
                        });
                    }
                    if !any {
                        paragraph(ui, "Nada corresponde ao filtro.", p.text_muted);
                    }
                });
            footer(ui, |ui| {
                if secondary_button(ui, p, None, "Fechar", true).clicked() {
                    actions.push(UiAction::CloseIgnoredModal);
                }
                if secondary_button(ui, p, None, "Mostrar todos de novo", true).clicked() {
                    actions.push(UiAction::RestoreAllIgnored);
                }
            });
        },
    );
}

fn render_stale(
    ctx: &egui::Context,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let programs = data
        .orphan_report
        .as_ref()
        .map_or(&[][..], |r| r.stale_programs.as_slice());
    modal(
        ctx,
        p,
        "stale-entries",
        580.0,
        (Icon::Registry, p.text_secondary),
        &format!("Cadastros órfãos no Registro ({})", programs.len()),
        |ui| {
            paragraph(
                ui,
                "O Windows ainda lista estes programas, mas a pasta deles não existe mais. Você pode remover cadastros órfãos com backup automático na aba Registro, ou copiar a chave abaixo.",
                p.text_secondary,
            );
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt("stale-list")
                .max_height(320.0)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for program in programs {
                        let key = program
                            .registry_path
                            .split(" [")
                            .next()
                            .unwrap_or(&program.registry_path);
                        row_frame(p).show(ui, |ui| {
                            hrow(ui, 24.0, |ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if icon_button(ui, p, Icon::Copy, "Copiar a chave", true)
                                            .clicked()
                                        {
                                            ui.ctx().copy_text(key.to_owned());
                                            actions.push(UiAction::ShowToast(
                                                "Chave copiada.".into(),
                                                false,
                                            ));
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                let name = elided(
                                                    ui,
                                                    &program.name,
                                                    font_semibold(13.0),
                                                    p.text_primary,
                                                    ui.available_width(),
                                                );
                                                ui.label(name);
                                            },
                                        );
                                    },
                                );
                            });
                            if !program.location.is_empty() {
                                ui.label(
                                    RichText::new("Pasta que não existe mais")
                                        .font(font_body(12.0))
                                        .color(p.text_muted),
                                );
                                path_label(ui, p, &program.location);
                            }
                            path_label(ui, p, key);
                        });
                    }
                });
            footer(ui, |ui| {
                if secondary_button(ui, p, None, "Fechar", true).clicked() {
                    actions.push(UiAction::CloseStaleModal);
                }
            });
        },
    );
}

fn render_delete_inventory(
    ctx: &egui::Context,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let Some(pending) = &data.pending_inventory_delete else {
        return;
    };
    let permanent = data.permanent_delete;
    modal(
        ctx,
        p,
        "delete-inventory",
        480.0,
        (Icon::Trash, p.danger),
        if permanent {
            "Excluir esta análise permanentemente?"
        } else {
            "Excluir esta análise?"
        },
        |ui| {
            paragraph(
                ui,
                &format!(
                    "{}, {} da desinstalação, {}",
                    pending.program_name,
                    pending.phase.to_lowercase(),
                    audit::format_date(pending.timestamp)
                ),
                p.text_primary,
            );
            paragraph(
                ui,
                if permanent {
                    "Tem certeza que deseja excluir de maneira irreversível? Só o registro salvo pelo Rastro será apagado definitivamente. Os arquivos do programa não são tocados."
                } else {
                    "Só o registro salvo pelo Rastro vai para a Lixeira. Os arquivos do programa não são tocados."
                },
                p.text_secondary,
            );
            footer(ui, |ui| {
                if danger_button(
                    ui,
                    p,
                    Some(Icon::Trash),
                    if permanent {
                        "Confirmar exclusão permanente"
                    } else {
                        "Excluir análise"
                    },
                    true,
                    true,
                )
                .clicked()
                {
                    actions.push(UiAction::ConfirmDeleteInventory);
                }
                if secondary_button(ui, p, None, "Cancelar", true).clicked() {
                    actions.push(UiAction::CancelDeleteInventory);
                }
            });
        },
    );
}

fn render_clean_registry_hkcu(
    ctx: &egui::Context,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let Some(pending) = &data.pending_registry_clean else {
        return;
    };
    let count = pending.items.len();
    let hkcu_count = pending
        .items
        .iter()
        .filter(|i| i.hive == crate::registry::RegistryHive::Hkcu)
        .count();
    let hklm_count = count.saturating_sub(hkcu_count);
    let needs_admin = hklm_count > 0;
    let modal_title = if needs_admin {
        format!(
            "Limpar {} do Registro (Admin)?",
            count_of(count, "referência morta", "referências mortas")
        )
    } else {
        format!(
            "Limpar {} em HKCU?",
            count_of(count, "referência morta", "referências mortas")
        )
    };
    modal(
        ctx,
        p,
        "confirm-clean-registry",
        620.0,
        (Icon::ShieldCheck, if needs_admin { p.info } else { p.accent }),
        &modal_title,
        |ui| {
            egui::Frame::new()
                .fill(if needs_admin { p.info_soft } else { p.accent_soft })
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let backup_dir = crate::registry::backups_dir(&data.dados);
                    let backup_dir_str = backup_dir.display();
                    let msg = if needs_admin {
                        let scope_detail = if hkcu_count > 0 {
                            format!("{hkcu_count} do usuário (HKCU) + {hklm_count} do sistema (HKLM)")
                        } else {
                            format!("{hklm_count} do sistema (HKLM)")
                        };
                        format!(
                            "Escopo: {scope_detail}. Primeiro o Rastro salva um backup completo (.reg UTF-16LE + restauração em 1 clique) em {backup_dir_str}. Em seguida, o Windows pedirá permissão de Administrador (UAC) apenas para remover as chaves do sistema (HKLM) via canal seguro em memória."
                        )
                    } else {
                        format!(
                            "Antes de remover qualquer item, o Rastro salva automaticamente um backup completo (.reg UTF-16LE + restauração em 1 clique sem Administrador) em {backup_dir_str}."
                        )
                    };
                    paragraph(ui, &msg, p.text_primary);
                });
            ui.add_space(6.0);

            egui::ScrollArea::vertical()
                .id_salt("confirm-reg-targets")
                .max_height(240.0)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for item in &pending.items {
                        row_frame(p).show(ui, |ui| {
                            let label = if item.value_name.is_empty() {
                                item.path.clone()
                            } else {
                                format!("{}  →  {}", item.path, item.value_name)
                            };
                            path_label(ui, p, &label);
                            let scope = if item.hive == crate::registry::RegistryHive::Hklm {
                                "Sistema (Admin)"
                            } else {
                                "Usuário"
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{scope} · {} · {}",
                                    item.category.label(),
                                    item.missing_target
                                ))
                                .font(font_body(11.5))
                                .color(p.text_secondary),
                            );
                        });
                    }
                });

            footer(ui, |ui| {
                let (btn_icon, btn_label) = if needs_admin {
                    (Icon::ShieldCheck, "Fazer backup e limpar (Admin)")
                } else {
                    (Icon::Trash, "Fazer backup e limpar")
                };
                if danger_button(
                    ui,
                    p,
                    Some(btn_icon),
                    btn_label,
                    !data.registry_mutate_busy,
                    true,
                )
                .clicked()
                {
                    actions.push(UiAction::ConfirmCleanRegistryHkcu);
                }
                if secondary_button(ui, p, None, "Cancelar", true).clicked() {
                    actions.push(UiAction::DismissCleanRegistryModal);
                }
            });
        },
    );
}

fn render_registry_backups(
    ctx: &egui::Context,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    modal(
        ctx,
        p,
        "registry-backups",
        600.0,
        (Icon::Undo, p.accent),
        &format!("Backups do Registro ({})", data.registry_backups.len()),
        |ui| {
            paragraph(
                ui,
                "Cada limpeza no Registro gera um backup automático (.reg e JSON) que pode ser restaurado em 1 clique. Backups em HKCU restauram direto; backups com chaves do sistema (HKLM) pedem permissão de Administrador (UAC).",
                p.text_secondary,
            );
            ui.add_space(6.0);

            if data.registry_backups.is_empty() {
                row_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    paragraph(
                        ui,
                        "Nenhum backup salvo ainda. Eles são criados automaticamente antes de qualquer limpeza no Registro.",
                        p.text_muted,
                    );
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("reg-backups-list")
                    .max_height(300.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        for b in &data.registry_backups {
                            row_frame(p).show(ui, |ui| {
                                hrow(ui, 30.0, |ui| {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let restore_lbl = if b.has_hklm {
                                                "Restaurar (Admin)"
                                            } else {
                                                "Restaurar"
                                            };
                                            if secondary_button(
                                                ui,
                                                p,
                                                Some(if b.has_hklm {
                                                    Icon::ShieldCheck
                                                } else {
                                                    Icon::Undo
                                                }),
                                                restore_lbl,
                                                !data.registry_mutate_busy,
                                            )
                                            .clicked()
                                            {
                                                actions.push(UiAction::RestoreRegistryBackup(
                                                    b.json_path.clone(),
                                                ));
                                            }
                                            if b.has_hklm {
                                                semantic_badge(
                                                    ui,
                                                    None,
                                                    "HKLM",
                                                    p.info,
                                                    p.info_soft,
                                                );
                                            }
                                            if b.restored_at.is_some() {
                                                semantic_badge(
                                                    ui,
                                                    Some(Icon::Check),
                                                    "Restaurado",
                                                    p.accent,
                                                    p.accent_soft,
                                                );
                                            }
                                            ui.with_layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    let title = elided(
                                                        ui,
                                                        &b.description,
                                                        font_semibold(13.0),
                                                        p.text_primary,
                                                        ui.available_width(),
                                                    );
                                                    ui.label(title);
                                                },
                                            );
                                        },
                                    );
                                });
                                let reg_name = b
                                    .reg_path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("");
                                ui.label(
                                    RichText::new(format!(
                                        "{}  ·  {}  ·  {}  ·  {reg_name}",
                                        audit::format_date(b.created_at),
                                        count_of(b.keys_count, "chave", "chaves"),
                                        count_of(b.values_count, "valor", "valores"),
                                    ))
                                    .font(font_body(11.5))
                                    .color(p.text_muted),
                                );
                            });
                        }
                    });
            }

            footer(ui, |ui| {
                if secondary_button(ui, p, None, "Fechar", true).clicked() {
                    actions.push(UiAction::CloseRegistryBackupsModal);
                }
                if secondary_button(ui, p, Some(Icon::FolderOpen), "Abrir pasta", true).clicked() {
                    actions.push(UiAction::OpenRegistryBackupsFolder);
                }
            });
        },
    );
}

fn render_registry_ignored(
    ctx: &egui::Context,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    modal(
        ctx,
        p,
        "registry-ignored",
        560.0,
        (Icon::EyeOff, p.text_secondary),
        &format!("Entradas ignoradas no Registro ({})", data.registry_ignored.len()),
        |ui| {
            paragraph(
                ui,
                "Estas entradas não aparecem na varredura de referências mortas.",
                p.text_secondary,
            );
            search_input(
                ui,
                p,
                &mut inputs.registry_ignored_search,
                "Filtrar",
                egui::Id::new("reg-ignored-search"),
                false,
            );
            let needle = inputs.registry_ignored_search.to_lowercase();
            egui::ScrollArea::vertical()
                .id_salt("reg-ignored-list")
                .max_height(280.0)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    let mut any = false;
                    for id in data
                        .registry_ignored
                        .iter()
                        .filter(|id| needle.is_empty() || id.to_lowercase().contains(&needle))
                    {
                        any = true;
                        row_frame(p).show(ui, |ui| {
                            hrow(ui, 32.0, |ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if secondary_button(
                                            ui,
                                            p,
                                            Some(Icon::Undo),
                                            "Mostrar de novo",
                                            !data.registry_mutate_busy,
                                        )
                                        .clicked()
                                        {
                                            actions.push(UiAction::RestoreIgnoredRegistryItem(
                                                id.clone(),
                                            ));
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| path_label(ui, p, id),
                                        );
                                    },
                                );
                            });
                        });
                    }
                    if !any {
                        paragraph(ui, "Nada corresponde ao filtro.", p.text_muted);
                    }
                });
            footer(ui, |ui| {
                if secondary_button(ui, p, None, "Fechar", true).clicked() {
                    actions.push(UiAction::CloseRegistryIgnoredModal);
                }
                if secondary_button(
                    ui,
                    p,
                    None,
                    "Mostrar todos de novo",
                    !data.registry_mutate_busy,
                )
                .clicked()
                {
                    actions.push(UiAction::RestoreAllIgnoredRegistry);
                }
            });
        },
    );
}

/// Group of settings in the style of macOS: rows on one rounded panel, split by hairlines.
fn settings_group(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(motion::mix(p.surface_raised, p.text_primary, 0.035))
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 0))
}

fn settings_section(ui: &mut egui::Ui, p: &Palette, title: &str) {
    ui.add_space(4.0);
    ui.label(
        RichText::new(title)
            .font(font_semibold(12.0))
            .color(p.text_muted),
    );
    ui.add_space(6.0);
}

/// One row: title and explanation on the left, the control on the right.
fn settings_row(
    ui: &mut egui::Ui,
    p: &Palette,
    title: &str,
    detail: &str,
    control_width: f32,
    add_control: impl FnOnce(&mut egui::Ui),
) {
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        let text_w = (ui.available_width() - control_width - 16.0).max(180.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                RichText::new(title)
                    .font(font_semibold(13.0))
                    .color(p.text_primary),
            );
            ui.label(
                RichText::new(detail)
                    .font(font_body(12.0))
                    .color(p.text_secondary),
            );
        });
        ui.with_layout(
            egui::Layout::right_to_left(egui::Align::Center),
            add_control,
        );
    });
    ui.add_space(12.0);
}

fn settings_divider(ui: &mut egui::Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().hline(rect.x_range(), rect.center().y, Stroke::new(1.0_f32, p.divider));
}

fn render_settings(
    ctx: &egui::Context,
    data: &AppData,
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let close = sheet(ctx, p, "settings-modal", 500.0, None, "Configurações", true, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;

        settings_section(ui, p, "Geral");
        settings_group(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            settings_row(ui, p, "Aparência", "Tema claro ou escuro.", 150.0, |ui| {
                let mut mode = data.theme_mode;
                segmented_tabs(
                    ui,
                    p,
                    &mut mode,
                    &[(ThemeMode::Light, "Claro"), (ThemeMode::Dark, "Escuro")],
                );
                if mode != data.theme_mode {
                    actions.push(UiAction::ToggleTheme);
                }
            });
            settings_divider(ui, p);
            settings_row(
                ui,
                p,
                "Mapear unidades fixas ao abrir",
                "Em segundo plano e com baixa prioridade. Unidades removíveis ficam de fora.",
                48.0,
                |ui| {
                    if toggle_switch(
                        ui,
                        p,
                        data.auto_scan_disks,
                        p.switch_on,
                        "Mapear unidades fixas ao abrir",
                    )
                    .clicked()
                    {
                        actions.push(UiAction::ToggleAutoScanDisks);
                    }
                },
            );
        });

        ui.add_space(18.0);
        settings_section(ui, p, "Remoção");
        settings_group(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            let asking = inputs.confirm_permanent_delete && !data.permanent_delete;
            settings_row(
                ui,
                p,
                "Exclusão permanente",
                "Apaga sem passar pela Lixeira do Windows. Serve quando a Lixeira está desativada.",
                48.0,
                |ui| {
                    if toggle_switch(
                        ui,
                        p,
                        data.permanent_delete,
                        p.switch_danger,
                        "Exclusão permanente",
                    )
                    .clicked()
                    {
                        // Turning it off is always safe; turning it on asks first.
                        if data.permanent_delete {
                            actions.push(UiAction::TogglePermanentDelete);
                        } else {
                            inputs.confirm_permanent_delete = !inputs.confirm_permanent_delete;
                        }
                    }
                },
            );
            if asking || data.permanent_delete {
                danger_note(
                    ui,
                    p,
                    if asking {
                        "Depois de ativar, tudo o que você remover será apagado para sempre, sem passar pela Lixeira. Não dá para desfazer nem recuperar. Ativar mesmo assim?"
                    } else {
                        "Tudo o que você remover será apagado para sempre, sem passar pela Lixeira. Não dá para desfazer nem recuperar. As proteções do sistema continuam ativas."
                    },
                    |ui| {
                        if !asking {
                            return;
                        }
                        ui.add_space(8.0);
                        hrow(ui, 30.0, |ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                if danger_button(ui, p, None, "Ativar", true, true).clicked() {
                                    actions.push(UiAction::TogglePermanentDelete);
                                }
                                if secondary_button(ui, p, None, "Cancelar", true).clicked() {
                                    inputs.confirm_permanent_delete = false;
                                }
                            });
                        });
                    },
                );
                ui.add_space(12.0);
            }
        });
        if !data.permanent_delete && !inputs.confirm_permanent_delete {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Padrão seguro: tudo o que você remover vai para a Lixeira.")
                    .font(font_body(11.5))
                    .color(p.text_muted),
            );
        }

        ui.add_space(18.0);
        settings_section(ui, p, "Dados");
        settings_group(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            let folder = data.dados.to_string_lossy();
            settings_row(
                ui,
                p,
                "Pasta de dados",
                &format!("Análises, backups e preferências ficam em {folder}."),
                90.0,
                |ui| {
                    if secondary_button(ui, p, Some(Icon::FolderOpen), "Abrir", true).clicked() {
                        actions.push(UiAction::OpenDadosFolder);
                    }
                },
            );
        });

        ui.add_space(22.0);
        credit(ui, p, actions);
    });
    if close {
        actions.push(UiAction::CloseSettingsModal);
    }
}


/// Red note inside a settings group, with room for buttons under the text.
fn danger_note(
    ui: &mut egui::Ui,
    p: &Palette,
    text: &str,
    add_below: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::new()
        .fill(p.danger_soft)
        .corner_radius(CornerRadius::same(9))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            let inner_w = ui.available_width();
            ui.set_width(inner_w);
            ui.horizontal_top(|ui| {
                draw_icon(ui, Icon::AlertTriangle, 15.0, p.danger);
                ui.vertical(|ui| {
                    ui.set_width((inner_w - 24.0).max(180.0));
                    // Opens with a bold "ATENÇÃO!": this switch makes every removal permanent.
                    let mut job = egui::text::LayoutJob::default();
                    let format = |font| egui::text::TextFormat {
                        font_id: font,
                        color: p.danger,
                        ..Default::default()
                    };
                    job.append("ATENÇÃO!", 0.0, format(font_semibold(12.0)));
                    job.append(text, 4.0, format(font_body(12.0)));
                    ui.add(egui::Label::new(job).wrap());
                });
            });
            add_below(ui);
        });
}

/// "feito por lfazzion", faint and centered, with the name underlined as a link to the project
/// page on GitHub.
fn credit(ui: &mut egui::Ui, p: &Palette, actions: &mut Vec<UiAction>) {
    use egui::text::{LayoutJob, TextFormat};
    let faint = motion::mix(p.text_muted, p.surface_raised, 0.35);
    let lead = ui
        .painter()
        .layout_no_wrap("feito por ".to_owned(), font_body(12.0), faint);
    let name = "lfazzion";
    let name_width = ui
        .painter()
        .layout_no_wrap(name.to_owned(), font_body(12.0), faint)
        .size()
        .x;
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(lead.size().x + name_width, lead.size().y),
            egui::Sense::hover(),
        );
        let name_rect = egui::Rect::from_min_size(
            egui::pos2(rect.left() + lead.size().x, rect.top()),
            egui::vec2(name_width, rect.height()),
        );
        let response = ui.interact(name_rect, ui.id().with("author-link"), egui::Sense::click());
        let hover = motion::hover(ui.ctx(), response.id, response.hovered());
        let color = motion::mix(faint, p.text_secondary, hover);
        ui.painter().galley(rect.min, lead, faint);
        let mut job = LayoutJob::default();
        job.append(
            name,
            0.0,
            TextFormat {
                font_id: font_body(12.0),
                color,
                underline: Stroke::new(1.0_f32, color),
                ..Default::default()
            },
        );
        let galley = ui.painter().layout_job(job);
        ui.painter().galley(name_rect.min, galley, color);
        if finish_button(ui, response, name_rect, 4, true, "lfazzion, página do projeto no GitHub")
            .on_hover_text("Abrir a página do projeto no GitHub")
            .clicked()
        {
            actions.push(UiAction::OpenProjectPage);
        }
    });
}
