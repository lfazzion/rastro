use crate::{
    audit,
    ui::{
        AppData, PreparedBatch, UiAction, UiInputs,
        components::{
            checkbox, danger_button, elided, elided_path, hrow, icon_button, search_input,
            secondary_button, semantic_badge,
        },
        count_of,
        icons::{Icon, draw_icon},
        theme::{Palette, font_body, font_mono, font_semibold},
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
        render_cleanup(ctx, batch, inputs, p, actions);
    } else if data.pending_inventory_delete.is_some() {
        render_delete_inventory(ctx, data, p, actions);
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
    (icon, icon_color): (Icon, egui::Color32),
    title: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Modal::new(egui::Id::new(id))
        .backdrop_color(p.backdrop)
        .frame(
            egui::Frame::new()
                .fill(p.surface_raised)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(width);
            hrow(ui, 26.0, |ui| {
                draw_icon(ui, icon, 18.0, icon_color);
                ui.add_space(2.0);
                ui.label(
                    RichText::new(title)
                        .font(font_semibold(17.0))
                        .color(p.text_primary),
                );
            });
            ui.add_space(4.0);
            add_contents(ui);
        });
}

fn paragraph(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).font(font_body(13.0)).color(color));
}

fn row_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.input_bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 7))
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
    inputs: &mut UiInputs,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let title = match batch.targets.as_slice() {
        [target] if target.is_file() => "Enviar este arquivo à Lixeira?".to_owned(),
        [_] => "Enviar esta pasta à Lixeira?".to_owned(),
        targets => format!("Enviar {} itens à Lixeira?", targets.len()),
    };
    modal(
        ctx,
        p,
        "confirm-cleanup",
        600.0,
        (Icon::Trash, p.danger),
        &title,
        |ui| {
            paragraph(
                ui,
                &format!(
                    "{} em {}. Você pode restaurar tudo pela Lixeira enquanto ela não for esvaziada.",
                    audit::bytes(batch.total_bytes),
                    count_of(batch.total_files, "arquivo", "arquivos"),
                ),
                p.text_secondary,
            );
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
                if danger_button(
                    ui,
                    p,
                    Some(Icon::Trash),
                    "Enviar à Lixeira",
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
        (Icon::Key, p.text_secondary),
        &format!("Cadastros órfãos no Registro ({})", programs.len()),
        |ui| {
            paragraph(
                ui,
                "O Windows ainda lista estes programas, mas a pasta deles não existe mais. O Rastro não altera o Registro: copie a chave se quiser removê-la manualmente.",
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
    modal(
        ctx,
        p,
        "delete-inventory",
        460.0,
        (Icon::Trash, p.danger),
        "Excluir esta análise?",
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
                "Só o registro salvo pelo Rastro vai para a Lixeira. Os arquivos do programa não são tocados.",
                p.text_secondary,
            );
            footer(ui, |ui| {
                if danger_button(ui, p, Some(Icon::Trash), "Excluir análise", true, true).clicked()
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
