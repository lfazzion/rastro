use crate::{
    audit,
    ui::{
        AppData, UiAction, UiInputs, ViewCaches,
        components::{
            LIST_ROW_HEIGHT, ListRow, empty_state, hrow, icon_button, search_input,
            secondary_button, split_widths, vertical_split_divider, virtual_rows,
        },
        count_of,
        icons::Icon,
        theme::{Palette, font_semibold},
        uninstall_view,
    },
};
use eframe::egui::{self, RichText, Vec2};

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
            RichText::new("Histórico")
                .font(font_semibold(20.0))
                .color(p.text_primary),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icon_button(ui, p, Icon::Refresh, "Atualizar a lista (F5)", true).clicked() {
                actions.push(UiAction::ReloadHistory);
            }
            if secondary_button(ui, p, Some(Icon::FolderOpen), "Abrir pasta", true)
                .on_hover_text("Pasta onde as análises ficam salvas")
                .clicked()
            {
                actions.push(UiAction::OpenPath(data.dados.join("auditorias")));
            }
        });
    });
    ui.add_space(10.0);

    if data.history.is_empty() {
        empty_state(
            ui,
            p,
            Icon::History,
            "Nenhuma análise salva",
            "As análises feitas na tela Desinstalar, antes e depois da remoção de um programa, ficam guardadas aqui.",
        );
        return;
    }

    let (list_w, detail_w) = split_widths(ui, 0.32, (270.0, 420.0));
    let height = ui.available_height();
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| render_list(ui, data, inputs, caches, p, actions),
        );
        vertical_split_divider(ui, p, height);
        ui.allocate_ui_with_layout(
            Vec2::new(detail_w, height),
            egui::Layout::top_down(egui::Align::LEFT),
            // An analysis just made in Desinstalar is not in the history until it is saved.
            |ui| match data.result.as_ref().filter(|_| data.result_path.is_some()) {
                Some(snapshot) => {
                    egui::ScrollArea::vertical()
                        .id_salt("history-details")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            uninstall_view::render_snapshot_results(
                                ui, snapshot, data, inputs, caches, p, actions,
                            );
                        });
                }
                None => empty_state(ui, p, Icon::File, "Selecione uma análise da lista", ""),
            },
        );
    });
}

fn render_list(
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
        &mut inputs.history_search,
        "Filtrar (Ctrl+F)",
        egui::Id::new("history-search-input"),
        inputs.focus_search,
    );
    if caches.history_indices.is_empty() {
        empty_state(ui, p, Icon::Search, "Nada corresponde ao filtro", "");
        return;
    }
    virtual_rows(
        ui,
        "history-list",
        LIST_ROW_HEIGHT,
        caches.history_indices.len(),
        f32::INFINITY,
        |ui, pos| {
            let idx = caches.history_indices[pos];
            let item = &data.history[idx];
            let badge = if item.phase == "Depois" {
                ("Depois", p.accent, p.accent_soft)
            } else {
                ("Antes", p.info, p.info_soft)
            };
            let response = ListRow {
                title: &item.program.name,
                title_right: None,
                badge: Some(badge),
                meta: format!(
                    "{}  ·  {}",
                    audit::format_date(item.timestamp),
                    count_of(item.files, "arquivo", "arquivos")
                ),
                meta_is_path: false,
                meta_right: Some(audit::bytes(item.bytes)),
                checked: None,
                active: data.result_path.as_ref() == Some(&item.path),
            }
            .show(ui, p);
            if response.clicked && !data.busy() {
                actions.push(UiAction::SelectHistoryItem(idx));
            }
        },
    );
}
