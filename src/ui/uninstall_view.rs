use crate::{
    audit::{self, FileEntry, Program, Snapshot},
    cleanup,
    sizes::Size,
    ui::{
        AppData, AuditPhase, CleanupItemSpec, FileStateFilter, ProgramSort, Tab,
        UiAction, UiInputs, ViewCaches,
        components::{
            LIST_ROW_HEIGHT, ListRow, activity_line, checkbox, danger_button, drive_badge, dropdown, elided, empty_state,
            disclosure_icon, filter_pill, hrow, icon_button, path_row, primary_button, registry_rows,
            search_input,
            secondary_button, semantic_badge, split_widths, stat_strip,
            vertical_split_divider, virtual_rows,
        },
        count_of,
        icons::{Icon, draw_icon},
        theme::{Palette, font_body, font_mono, font_semibold},
        thousands,
    },
};
use eframe::egui::{
    self, RichText, Vec2, scroll_area::ScrollBarVisibility,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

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
            RichText::new("Desinstalar")
                .font(font_semibold(20.0))
                .color(p.text_primary),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icon_button(
                ui,
                p,
                Icon::Refresh,
                "Atualizar a lista de programas (F5)",
                !data.apps_loading && !data.scan_busy,
            )
            .clicked()
            {
                actions.push(UiAction::RefreshPrograms);
            }
        });
    });
    ui.add_space(10.0);

    let (list_w, stage_w) = split_widths(ui, 0.32, (270.0, 420.0));
    let height = ui.available_height();
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| render_program_list(ui, data, inputs, caches, p, actions),
        );
        vertical_split_divider(ui, p, height);
        ui.allocate_ui_with_layout(
            Vec2::new(stage_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| match &data.selected_program {
                Some(program) => render_stage(ui, program, data, inputs, caches, p, actions),
                None => empty_state(
                    ui,
                    p,
                    Icon::Package,
                    "Selecione um programa da lista",
                    "O Rastro anota os arquivos dele antes da remoção e depois mostra o que ficou para trás.",
                ),
            },
        );
    });
}

fn render_program_list(
    ui: &mut egui::Ui,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    search_input(
        ui,
        p,
        &mut inputs.program_search,
        "Buscar programa (Ctrl+F)",
        egui::Id::new("uninstall-program-search"),
        inputs.focus_search,
    );
    if caches.app_drives.len() > 1 {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            // Some programs do not inform a drive, so the sum of the drives would fall short.
            let hidden = !inputs.show_system_components;
            let total = caches.user_app_count + if hidden { 0 } else { caches.system_app_count };
            let all = inputs.program_drive_filter.is_none();
            if filter_pill(ui, p, "Todos", total, all) {
                inputs.program_drive_filter = None;
            }
            for (drive, count) in &caches.app_drives {
                let active = inputs
                    .program_drive_filter
                    .as_deref()
                    .is_some_and(|f| f.eq_ignore_ascii_case(drive));
                if filter_pill(ui, p, drive, *count, active) {
                    inputs.program_drive_filter = (!active).then(|| drive.clone());
                }
            }
        });
    }
    hrow(ui, 32.0, |ui| {
        if caches.system_app_count > 0 {
            checkbox(
                ui,
                p,
                &mut inputs.show_system_components,
                &format!("Componentes ({})", caches.system_app_count),
            )
            .on_hover_text("Mostra também componentes do Windows e bibliotecas");
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            dropdown(
                ui,
                p,
                Icon::Sort,
                "Ordenar a lista",
                &mut inputs.program_sort,
                &[
                    (ProgramSort::NameAsc, "Nome"),
                    (ProgramSort::SizeDesc, "Maiores"),
                ],
            );
        });
    });

    if caches.app_indices.is_empty() && !data.apps_loading {
        empty_state(ui, p, Icon::Search, "Nada corresponde ao filtro", "");
        return;
    }
    virtual_rows(
        ui,
        "programs-list",
        LIST_ROW_HEIGHT,
        caches.app_indices.len(),
        f32::INFINITY,
        |ui, pos| {
            let idx = caches.app_indices[pos];
            let program = &data.apps[idx];
            let meta = if program.publisher.is_empty() {
                "Fabricante não informado"
            } else {
                &program.publisher
            };
            let response = ListRow {
                title: &program.name,
                title_right: data
                    .size_of(program)
                    .map(|size| (size_text(size), p.text_secondary)),
                badge: None,
                meta: meta.to_owned(),
                meta_is_path: false,
                meta_right: Some(program.drive.clone()),
                checked: None,
                active: data
                    .selected_program
                    .as_ref()
                    .is_some_and(|s| s.key == program.key && s.name == program.name),
            }
            .show(ui, p);
            if response.clicked && !data.verifying() {
                actions.push(UiAction::SelectProgram(idx));
            }
        },
    );
}

/// Sizes that are not exact carry a "≈".
fn size_text(size: Size) -> String {
    let prefix = if size.approximate { "≈ " } else { "" };
    format!("{prefix}{}", audit::bytes(size.bytes))
}

fn card(p: &Palette, margin: egui::Margin) -> egui::Frame {
    crate::ui::components::card(p, margin)
}

fn render_stage(
    ui: &mut egui::Ui,
    program: &Program,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let installed = data.is_installed(program);
    egui::ScrollArea::vertical()
        .id_salt("uninstall-stage")
        .auto_shrink([false, false])
        // Keeps the width when the results arrive and the content starts to scroll.
        .scroll_bar_visibility(ScrollBarVisibility::AlwaysVisible)
        .show(ui, |ui| {
            card(p, egui::Margin::same(16)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                render_identity(ui, program, installed, data, p, actions);
                ui.add_space(4.0);
                render_activity(ui, data, p, actions);
                ui.add_space(8.0);
                render_steps(ui, program, installed, data, p, actions);
            });
            render_search_options(ui, inputs, installed, data, p, actions);

            if let Some(snapshot) = &data.result {
                ui.add_space(6.0);
                render_snapshot_results(ui, snapshot, data, inputs, caches, p, actions);
            }
        });
}

fn render_identity(
    ui: &mut egui::Ui,
    program: &Program,
    installed: bool,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    hrow(ui, 28.0, |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icon_button(
                ui,
                p,
                Icon::ExternalLink,
                "Abrir os Aplicativos instalados do Windows",
                !data.busy(),
            )
            .clicked()
            {
                actions.push(UiAction::OpenWindowsApps);
            }
            if !program.drive.is_empty() {
                drive_badge(ui, p, &program.drive);
            }
            if !installed && !data.apps_loading {
                semantic_badge(
                    ui,
                    Some(Icon::Check),
                    "Desinstalado",
                    p.accent,
                    p.accent_soft,
                );
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let title = elided(
                    ui,
                    &program.name,
                    font_semibold(18.0),
                    p.text_primary,
                    ui.available_width(),
                );
                ui.label(title).on_hover_text(&program.name);
            });
        });
    });
    let version = if program.version.is_empty() {
        String::new()
    } else {
        format!("versão {}", program.version)
    };
    let bundle_children = data
        .bundle_child_counts
        .get(&program.key)
        .copied()
        .unwrap_or(0);
    let measured_size = installed.then(|| data.size_of(program)).flatten();
    let size = match measured_size {
        Some(size) if size.approximate => format!("{} (estimado)", size_text(size)),
        Some(size) => size_text(size),
        None => String::new(),
    };
    let subcomponents = if bundle_children > 0 {
        count_of(bundle_children, "subcomponente MSI", "subcomponentes MSI")
    } else {
        String::new()
    };
    let meta: Vec<&str> = [
        program.publisher.as_str(),
        version.as_str(),
        size.as_str(),
        subcomponents.as_str(),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();
    if !meta.is_empty() {
        let meta_resp = ui.label(
            RichText::new(meta.join("  ·  "))
                .font(font_body(13.0))
                .color(p.text_secondary),
        );
        if let Some(sz) = measured_size {
            let tip = if sz.approximate {
                "Tamanho estimado informado pelo instalador no Registro (sem pasta dedicada ou componentes MSI medidos)."
            } else if bundle_children > 0 {
                "Tamanho real medido nos subcomponentes instalados deste pacote composto. A análise abaixo soma também dados em AppData e ProgramData."
            } else {
                "Tamanho medido na pasta de instalação. A análise abaixo inclui também dados em AppData, ProgramData e Documentos."
            };
            meta_resp.on_hover_text(tip);
        }
    }
    if !program.location.is_empty() {
        let (copied, open) = path_row(ui, p, &program.location, installed);
        if copied {
            actions.push(UiAction::ShowToast("Caminho copiado.".into(), false));
        }
        if open {
            actions.push(UiAction::OpenPath(PathBuf::from(&program.location)));
        }
    }
}

/// What the analysis is doing, or what it found.
fn render_activity(ui: &mut egui::Ui, data: &AppData, p: &Palette, actions: &mut Vec<UiAction>) {
    let (running, icon, color, text) = match (data.auditing, &data.fresh, &data.baseline) {
        (Some(AuditPhase::Before), ..) if data.uninstall_queued => (
            true,
            Icon::Check,
            p.accent,
            "Verificando os arquivos. O desinstalador abre em seguida.".to_owned(),
        ),
        (Some(AuditPhase::Before), ..) => (
            true,
            Icon::Check,
            p.accent,
            "Verificando os arquivos do programa…".to_owned(),
        ),
        (Some(AuditPhase::After), ..) => (
            true,
            Icon::Check,
            p.accent,
            "Procurando o que ficou para trás…".to_owned(),
        ),
        (None, ..) if data.audit_failed => {
            hrow(ui, 30.0, |ui| {
                draw_icon(ui, Icon::AlertTriangle, 15.0, p.warn);
                ui.label(
                    RichText::new("A análise não terminou.")
                        .font(font_body(13.0))
                        .color(p.text_secondary),
                );
                if secondary_button(ui, p, None, "Tentar de novo", true).clicked() {
                    actions.push(UiAction::BeginAudit(AuditPhase::Before));
                }
            });
            return;
        }
        (None, Some(fresh), _) if fresh.files.is_empty() => (
            false,
            Icon::AlertTriangle,
            p.warn,
            "Nenhum arquivo encontrado. Informe a pasta do programa em Opções da análise.".to_owned(),
        ),
        (None, Some(fresh), _) => (
            false,
            Icon::Check,
            p.accent,
            format!(
                "Pronto para comparar depois: {} e {} do Registro",
                count_of(fresh.files.len(), "arquivo", "arquivos"),
                count_of(fresh.registry.len(), "item", "itens")
            ),
        ),
        (None, None, Some(saved)) => (
            false,
            Icon::Check,
            p.accent,
            format!("Analisado {}", audit::format_age(saved.timestamp)),
        ),
        (None, None, None) => return,
    };
    activity_line(ui, p, running, icon, color, &text, &data.audit_progress);
}

fn render_steps(
    ui: &mut egui::Ui,
    program: &Program,
    installed: bool,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let busy = data.busy();
    let removed = data.has_baseline() && !installed;
    let verified = data
        .result
        .as_ref()
        .is_some_and(|r| r.phase == "Depois" && r.program.key == program.key);
    let epic_uninstaller = data.apps.iter().any(|a| {
        audit::same_program(a, program)
            && a.uninstall_string.starts_with("com.epicgames.launcher://")
    });
    let has_uninstaller = data.apps.iter().any(|a| {
        audit::same_program(a, program) && !a.uninstall_string.is_empty()
    });
    let watching = data
        .watching_uninstall
        .as_ref()
        .is_some_and(|(watched, _)| audit::same_program(watched, program));

    // Two real buttons in the order they are used. The one to press now is the primary button;
    // a line under them says what each one does.
    let uninstall_label = if removed {
        "Desinstalado"
    } else if watching {
        "Aguardando o desinstalador…"
    } else {
        "Desinstalar"
    };
    let uninstall_detail = if removed {
        "Programa removido"
    } else if watching {
        "Termine a desinstalação na janela que abriu"
    } else if data.uninstall_queued {
        "O desinstalador abre ao fim da análise"
    } else if epic_uninstaller {
        "Abre a biblioteca da Epic Games"
    } else if has_uninstaller {
        "Abre o desinstalador oficial"
    } else {
        "Abre as Configurações do Windows"
    };
    let verify_label = if data.verifying() {
        "Procurando…"
    } else if verified {
        "Verificar de novo"
    } else {
        "Verificar sobras"
    };
    let verify_detail = if removed || verified {
        "Mostra o que ficou para trás"
    } else {
        "Começa sozinha quando o desinstalador terminar"
    };
    let uninstall_enabled = !busy && installed && !data.uninstall_queued;
    let verify_enabled = !busy && data.auditing.is_none() && data.has_baseline();
    let uninstall_next = !removed && !watching;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
        let uninstall_icon = if removed { Icon::Check } else { Icon::ExternalLink };
        let uninstall = if uninstall_next {
            primary_button(ui, p, Some(uninstall_icon), uninstall_label, uninstall_enabled)
        } else {
            secondary_button(ui, p, Some(uninstall_icon), uninstall_label, uninstall_enabled)
        };
        if uninstall.on_hover_text(uninstall_detail).clicked() {
            actions.push(UiAction::Uninstall);
        }
        let verify = if removed && !verified {
            primary_button(ui, p, Some(Icon::Radar), verify_label, verify_enabled)
        } else {
            secondary_button(ui, p, Some(Icon::Radar), verify_label, verify_enabled)
        };
        if verify.on_hover_text(verify_detail).clicked() {
            actions.push(UiAction::BeginAudit(AuditPhase::After));
        }
    });
    ui.add_space(2.0);
    let caption = if verified {
        "Sobras verificadas. O resultado está abaixo.".to_owned()
    } else if removed {
        "Programa removido. Verifique o que ficou para trás.".to_owned()
    } else {
        format!(
            "{uninstall_detail}. A verificação de sobras começa sozinha quando o desinstalador terminar."
        )
    };
    ui.label(
        RichText::new(caption)
            .font(font_body(12.0))
            .color(p.text_muted),
    );
}

fn render_search_options(
    ui: &mut egui::Ui,
    inputs: &mut UiInputs,
    installed: bool,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    egui::CollapsingHeader::new(
        RichText::new("Opções da análise")
            .font(font_body(13.0))
            .color(p.text_secondary),
    )
    .icon(disclosure_icon)
    .show(ui, |ui| {
        ui.add_enabled_ui(!data.busy(), |ui| {
            for (label, hint, text) in [
                (
                    "Outros nomes do programa, um por linha",
                    "Ex.: NomeDoExecutavel",
                    &mut inputs.extra_terms,
                ),
                (
                    "Outras pastas para examinar, uma por linha",
                    r"Ex.: D:\Jogos\MeuApp",
                    &mut inputs.extra_paths,
                ),
            ] {
                let label = ui.label(
                    RichText::new(label)
                        .font(font_body(12.0))
                        .color(p.text_secondary),
                );
                ui.add(
                    egui::TextEdit::multiline(text)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text(hint),
                )
                .labelled_by(label.id);
            }
            checkbox(
                ui,
                p,
                &mut inputs.include_registry,
                "Procurar também no Registro (somente consulta)",
            );
            let phase = if installed {
                AuditPhase::Before
            } else {
                AuditPhase::After
            };
            let enabled = !data.busy() && (installed || data.has_baseline());
            if secondary_button(ui, p, Some(Icon::Refresh), "Analisar de novo", enabled).clicked() {
                actions.push(UiAction::BeginAudit(phase));
            }
        });
    });
}

/// Result of one analysis, shown both in Desinstalar and in Histórico.
pub fn render_snapshot_results(
    ui: &mut egui::Ui,
    s: &Arc<Snapshot>,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let is_after = s.phase == "Depois";
    let installed = data.is_installed(&s.program);
    // Leftovers can only be removed once the program itself is gone.
    let can_remove = is_after && !installed;

    render_result_header(ui, s, is_after, data, p, actions);
    if is_after && installed {
        card(p, egui::Margin::symmetric(12, 10))
            .fill(p.warn_soft)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    draw_icon(ui, Icon::AlertTriangle, 15.0, p.warn);
                    ui.label(
                        RichText::new(
                            "Este programa ainda está instalado, então a remoção fica bloqueada.",
                        )
                        .font(font_body(13.0))
                        .color(p.warn),
                    );
                });
            });
    }

    let mut stats = vec![
        (
            if is_after { "Sobras" } else { "Arquivos" },
            thousands(s.files.len()),
            None,
        ),
        (
            "Tamanho",
            audit::bytes(caches.result_total_bytes),
            None,
        ),
    ];
    if is_after {
        stats.push(("Já removidos", thousands(s.removed_files), None));
    }
    stats.push(("No Registro", thousands(s.registry.len()), None));
    stat_strip(ui, p, &stats);

    if !is_after
        && let Some(install_sz) = data.size_of(&s.program)
    {
        let total = caches.result_total_bytes;
        if !install_sz.approximate
            && total > install_sz.bytes.saturating_add(25 * 1024 * 1024)
            && total.saturating_mul(4) >= install_sz.bytes.saturating_mul(5)
        {
            let extra = total - install_sz.bytes;
            ui.label(
                RichText::new(format!(
                    "Inclui {} de dados e caches fora da pasta de instalação (ex.: AppData / ProgramData).",
                    audit::bytes(extra)
                ))
                .font(font_body(12.0))
                .color(p.text_muted),
            );
        } else if install_sz.approximate
            && install_sz.bytes > total.saturating_add(25 * 1024 * 1024)
            && install_sz.bytes >= total.saturating_mul(2)
        {
            ui.label(
                RichText::new(
                    "O tamanho com ≈ no cabeçalho é apenas uma estimativa do instalador; acima estão os arquivos realmente localizados.",
                )
                .font(font_body(12.0))
                .color(p.text_muted),
            );
        }
    }

    if can_remove {
        render_selection_bar(ui, s, data, caches, p, actions);
        render_roots(ui, s, data, caches, p, actions);
    }
    render_files(ui, s, is_after, can_remove, data, inputs, caches, p, actions);
    if let Some(file) = data.selected_file.and_then(|i| s.files.get(i)) {
        render_file_details(ui, s, file, can_remove, data, p, actions);
    }
    render_registry(ui, s, inputs, caches, p, actions);

    if !s.issues.is_empty() {
        egui::CollapsingHeader::new(
            RichText::new(format!("Avisos da análise ({})", s.issues.len()))
                .font(font_body(13.0))
                .color(p.text_secondary),
        )
        .icon(disclosure_icon)
        .show(ui, |ui| {
            for issue in &s.issues {
                ui.label(
                    RichText::new(issue)
                        .font(font_mono(12.0))
                        .color(p.text_muted),
                );
            }
        });
    }
}

fn render_result_header(
    ui: &mut egui::Ui,
    s: &Snapshot,
    is_after: bool,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let in_history = data.tab == Tab::History;
    let title = match (in_history, is_after) {
        (true, _) => s.program.name.as_str(),
        (false, true) => "Depois da desinstalação",
        (false, false) => "Antes da desinstalação",
    };
    hrow(ui, 28.0, |ui| {
        let title = elided(
            ui,
            title,
            font_semibold(if in_history { 18.0 } else { 15.0 }),
            p.text_primary,
            ui.available_width() - 90.0,
        );
        ui.label(title);
        if in_history {
            let (text, fg, bg) = if is_after {
                ("Depois", p.accent, p.accent_soft)
            } else {
                ("Antes", p.info, p.info_soft)
            };
            semantic_badge(ui, None, text, fg, bg);
        }
    });
    let mut meta = format!(
        "{}  ·  {}",
        audit::format_date(s.timestamp),
        count_of(s.examined, "arquivo examinado", "arquivos examinados")
    );
    if !s.internal_names.is_empty() {
        meta.push_str(&format!(
            "  ·  também conhecido como {}",
            s.internal_names.join(", ")
        ));
    }
    ui.label(
        RichText::new(meta)
            .font(font_body(13.0))
            .color(p.text_secondary),
    );

    let Some(path) = &data.result_path else {
        if secondary_button(ui, p, Some(Icon::File), "Salvar no histórico", true)
            .on_hover_text("Ao desinstalar por aqui, a análise é salva sozinha")
            .clicked()
        {
            actions.push(UiAction::SaveAnalysis);
        }
        return;
    };
    ui.horizontal_wrapped(|ui| {
        let saved = data.history.iter().position(|h| &h.path == path);
        if let Some(idx) = saved.filter(|_| in_history)
            && secondary_button(
                ui,
                p,
                Some(Icon::Package),
                "Continuar em Desinstalar",
                !data.busy(),
            )
            .clicked()
        {
            actions.push(UiAction::ContinueComparisonFromHistory(idx));
        }
        if secondary_button(ui, p, Some(Icon::File), "Abrir relatório", true).clicked() {
            actions.push(UiAction::OpenPath(audit::report_md_path(path)));
        }
        if let Some(idx) = saved.filter(|_| in_history)
            && danger_button(
                ui,
                p,
                Some(Icon::Trash),
                "Excluir análise",
                !data.busy(),
                false,
            )
            .on_hover_text("Remove só este registro do histórico, não os arquivos listados")
            .clicked()
        {
            actions.push(UiAction::RequestDeleteInventory(idx));
        }
    });
}

fn render_selection_bar(
    ui: &mut egui::Ui,
    s: &Arc<Snapshot>,
    data: &AppData,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    let roots = || {
        caches
            .snapshot_roots
            .iter()
            .filter(|(root, ..)| data.selected_snapshot_roots.contains(root))
    };
    let active_files: Vec<PathBuf> = s
        .files
        .iter()
        .map(|f| PathBuf::from(&f.path))
        .filter(|p| data.selected_snapshot_files.contains(p))
        .collect();
    let count = roots().count() + active_files.len();
    if count == 0 {
        return;
    }
    hrow(ui, 36.0, |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = if data.permanent_delete {
                format!("Excluir {count}")
            } else {
                format!("Enviar {count} à Lixeira")
            };
            if danger_button(ui, p, Some(Icon::Trash), &label, data.can_clean(), true).clicked() {
                let mut specs: Vec<_> = roots()
                    .map(|(root, ..)| CleanupItemSpec::SnapshotRoot(root.clone(), Arc::clone(s)))
                    .collect();
                specs.extend(
                    active_files
                        .into_iter()
                        .map(|f| CleanupItemSpec::SnapshotFile(f, Arc::clone(s))),
                );
                actions.push(UiAction::PrepareCleanup(specs));
            }
            if secondary_button(ui, p, None, "Limpar seleção", true).clicked() {
                actions.push(UiAction::ClearSnapshotSelection);
            }
        });
    });
}

fn render_roots(
    ui: &mut egui::Ui,
    s: &Arc<Snapshot>,
    data: &AppData,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    if caches.snapshot_roots.is_empty() {
        return;
    }
    let mut all = caches
        .snapshot_roots
        .iter()
        .all(|(root, ..)| data.selected_snapshot_roots.contains(root));
    let label = format!("Pastas do programa ({})", caches.snapshot_roots.len());
    if checkbox(ui, p, &mut all, &label).clicked() {
        actions.push(UiAction::SelectAllSnapshotRoots(all));
    }
    for (root, count, bytes) in &caches.snapshot_roots {
        hrow(ui, LIST_ROW_HEIGHT, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if icon_button(
                    ui,
                    p,
                    Icon::Trash,
                    if data.permanent_delete {
                        "Excluir esta pasta"
                    } else {
                        "Enviar esta pasta à Lixeira"
                    },
                    data.can_clean(),
                )
                .clicked()
                {
                    actions.push(UiAction::PrepareCleanup(vec![
                        CleanupItemSpec::SnapshotRoot(root.clone(), Arc::clone(s)),
                    ]));
                }
                if icon_button(ui, p, Icon::FolderOpen, "Abrir a pasta", true).clicked() {
                    actions.push(UiAction::OpenPath(root.clone()));
                }
                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                    let name = root.file_name().unwrap_or_default();
                    let response = ListRow {
                        title: &name.to_string_lossy(),
                        title_right: Some((audit::bytes(*bytes), p.text_primary)),
                        badge: None,
                        meta: root.to_string_lossy().into_owned(),
                        meta_is_path: true,
                        meta_right: Some(count_of(*count, "arquivo", "arquivos")),
                        checked: Some(data.selected_snapshot_roots.contains(root)),
                        active: false,
                    }
                    .show(ui, p);
                    if response.clicked || response.checkbox_clicked {
                        actions.push(UiAction::ToggleSelectSnapshotRoot(root.clone()));
                    }
                });
            });
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn render_files(
    ui: &mut egui::Ui,
    s: &Snapshot,
    is_after: bool,
    can_remove: bool,
    data: &AppData,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    if s.files.is_empty() {
        return;
    }
    ui.add_space(4.0);
    search_input(
        ui,
        p,
        &mut inputs.file_search,
        "Filtrar arquivos por nome ou caminho",
        egui::Id::new("snapshot-file-filter"),
        false,
    );
    if is_after {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            let [remained, modified, after_only] = caches.file_state_counts;
            for (filter, label, count) in [
                (FileStateFilter::All, "Todos", s.files.len()),
                (FileStateFilter::Remained, "Permaneceram", remained),
                (FileStateFilter::Modified, "Alterados", modified),
                (FileStateFilter::AfterOnly, "Novos", after_only),
            ] {
                if filter_pill(ui, p, label, count, inputs.file_state_filter == filter) {
                    inputs.file_state_filter = filter;
                }
            }
        });
    }
    if can_remove && caches.visible_eligible_files > 0 {
        // Checked only when every visible removable file is selected.
        let mut all = data.selected_snapshot_files.len() >= caches.visible_eligible_files
            && caches
                .file_indices
                .iter()
                .filter_map(|&idx| s.files.get(idx))
                .filter(|f| {
                    f.other_programs.is_empty() && cleanup::protected_reason(&f.path, false).is_none()
                })
                .all(|f| data.selected_snapshot_files.contains(Path::new(&f.path)));
        let label = if caches.visible_eligible_files == 1 {
            "Selecionar 1 exibido".to_owned()
        } else {
            format!("Selecionar os {} exibidos", caches.visible_eligible_files)
        };
        if checkbox(ui, p, &mut all, &label).clicked() {
            actions.push(UiAction::SelectAllVisibleSnapshotFiles(all));
        }
    }

    if caches.file_indices.is_empty() {
        ui.label(
            RichText::new("Nada corresponde ao filtro.")
                .font(font_body(13.0))
                .color(p.text_muted),
        );
        return;
    }
    let rows_height = caches.file_indices.len() as f32 * (LIST_ROW_HEIGHT + 2.0);
    let max_height = (ui.ctx().content_rect().height() * 0.45).min(rows_height);
    card(p, egui::Margin::same(6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        virtual_rows(
            ui,
            "snapshot-files",
            LIST_ROW_HEIGHT,
            caches.file_indices.len(),
            max_height,
            |ui, pos| {
                let idx = caches.file_indices[pos];
                let Some(file) = s.files.get(idx) else {
                    return;
                };
                let path = Path::new(&file.path);
                let protected = cleanup::protected_reason(&file.path, false).is_some();
                let removable = can_remove && file.other_programs.is_empty() && !protected;
                let response = ListRow {
                    title: &path.file_name().unwrap_or_default().to_string_lossy(),
                    title_right: Some((audit::bytes(file.bytes), p.text_secondary)),
                    badge: (!file.other_programs.is_empty())
                        .then_some(("Outro programa", p.warn, p.warn_soft)),
                    meta: file.path.clone(),
                    meta_is_path: true,
                    meta_right: None,
                    checked: removable.then(|| data.selected_snapshot_files.contains(path)),
                    active: data.selected_file == Some(idx),
                }
                .show(ui, p);
                if response.checkbox_clicked {
                    actions.push(UiAction::ToggleSelectSnapshotFile(path.to_path_buf()));
                } else if response.clicked {
                    let already_open = data.selected_file == Some(idx);
                    actions.push(UiAction::SelectFileIndex((!already_open).then_some(idx)));
                }
            },
        );
    });
}

fn render_file_details(
    ui: &mut egui::Ui,
    s: &Arc<Snapshot>,
    file: &FileEntry,
    can_remove: bool,
    data: &AppData,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    card(p, egui::Margin::same(14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            if !file.state.is_empty() {
                semantic_badge(ui, None, &file.state, p.info, p.info_soft);
            }
            ui.label(
                RichText::new(&file.evidence)
                    .font(font_body(13.0))
                    .color(p.text_primary),
            );
        });
        if path_row(ui, p, &file.path, false).0 {
            actions.push(UiAction::ShowToast("Caminho copiado.".into(), false));
        }
        ui.label(
            RichText::new(format!(
                "{}  ·  modificado em {}",
                audit::bytes(file.bytes),
                audit::format_date(file.modified)
            ))
            .font(font_body(12.0))
            .color(p.text_muted),
        );
        if !file.other_programs.is_empty() {
            ui.label(
                RichText::new(format!(
                    "Pode pertencer a: {}. Por segurança, não é removido.",
                    file.other_programs.join(", ")
                ))
                .font(font_body(13.0))
                .color(p.warn),
            );
        }
        let protected_msg = cleanup::protected_reason(&file.path, false);
        if let Some(reason) = protected_msg {
            ui.label(
                RichText::new(format!("Somente consulta: {reason}"))
                    .font(font_body(12.5))
                    .color(p.text_muted),
            );
        }
        ui.horizontal(|ui| {
            if secondary_button(ui, p, Some(Icon::FolderOpen), "Abrir a pasta", true).clicked()
                && let Some(parent) = Path::new(&file.path).parent()
            {
                actions.push(UiAction::OpenPath(parent.to_path_buf()));
            }
            if can_remove
                && file.other_programs.is_empty()
                && protected_msg.is_none()
                && danger_button(
                    ui,
                    p,
                    Some(Icon::Trash),
                    if data.permanent_delete {
                        "Excluir"
                    } else {
                        "Enviar à Lixeira"
                    },
                    data.can_clean(),
                    false,
                )
                .clicked()
            {
                actions.push(UiAction::PrepareCleanup(vec![
                    CleanupItemSpec::SnapshotFile(PathBuf::from(&file.path), Arc::clone(s)),
                ]));
            }
        });
    });
}

fn render_registry(
    ui: &mut egui::Ui,
    s: &Snapshot,
    inputs: &mut UiInputs,
    caches: &ViewCaches,
    p: &Palette,
    actions: &mut Vec<UiAction>,
) {
    if s.registry.is_empty() {
        return;
    }
    let confirmed_count = s.registry.iter().filter(|r| r.confirmed).count();
    let header_title = if confirmed_count > 0 {
        format!(
            "Referências no Registro ({} · {} confirmada{}), somente consulta",
            s.registry.len(),
            confirmed_count,
            if confirmed_count == 1 { "" } else { "s" }
        )
    } else {
        format!(
            "Referências no Registro ({}), somente consulta",
            s.registry.len()
        )
    };
    egui::CollapsingHeader::new(
        RichText::new(header_title)
            .font(font_body(13.0))
            .color(p.text_secondary),
    )
    .icon(disclosure_icon)
    .show(ui, |ui| {
        hrow(ui, 34.0, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for (icon, label, copy_only) in [
                    (Icon::Download, "Exportar .reg", false),
                    (Icon::Copy, "Copiar lista", true),
                ] {
                    if secondary_button(ui, p, Some(icon), label, true).clicked() {
                        actions.push(UiAction::ExportRegistry {
                            title: s.program.name.clone(),
                            is_name_search: false,
                            copy_only,
                        });
                    }
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    search_input(
                        ui,
                        p,
                        &mut inputs.reg_search,
                        "Filtrar chaves",
                        egui::Id::new("snapshot-reg-filter"),
                        false,
                    );
                });
            });
        });
        card(p, egui::Margin::same(8)).show(ui, |ui| {
            let copied = registry_rows(
                ui,
                p,
                "snapshot-registry",
                caches.reg_indices.len(),
                240.0,
                |pos| &s.registry[caches.reg_indices[pos]],
            );
            if copied {
                actions.push(UiAction::ShowToast("Chave copiada.".into(), false));
            }
        });
    });
}
