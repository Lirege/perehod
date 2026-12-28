//! Тёмная тема Perehod и переиспользуемые элементы интерфейса (egui 0.38).
//!
//! Палитра: глубокий фон `#0F141B`, карточки `#1A2230`, тонкие рамки `#2A3444`,
//! бирюзовый акцент `#2DD4BF`, семантические цвета: зелёный `#22C55E`,
//! жёлтый `#F59E0B`, красный `#EF4444`, серый `#64748B`.
//! Здесь же помощники: [`card`], [`accent_card`], [`pill`], [`status_badge`],
//! [`section_title`], [`primary_button`], [`secondary_button`], [`danger_button`],
//! [`metric_card`], [`toggle`], [`segmented`].

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontId, Frame, InnerResponse, Layout, Margin,
    Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2,
};

use crate::view_model::StatusColor;

/// Основной фон окна (`#0F141B`).
pub const BG: Color32 = Color32::from_rgb(15, 20, 27);
/// Самый тёмный фон: поля ввода и вложенные блоки (`#0B0F15`).
pub const BG_DEEP: Color32 = Color32::from_rgb(11, 15, 21);
/// Фон боковой панели (`#0D121A`).
pub const SIDEBAR: Color32 = Color32::from_rgb(13, 18, 26);
/// Фон панелей/шапки (`#121821`).
pub const PANEL: Color32 = Color32::from_rgb(18, 24, 33);
/// Фон карточек (`#1A2230`).
pub const CARD: Color32 = Color32::from_rgb(26, 34, 48);
/// Альтернативный фон карточек (`#151C28`).
pub const CARD_ALT: Color32 = Color32::from_rgb(21, 28, 40);
/// Фон вторичных кнопок и наведения (`#1E2836`).
pub const SURFACE: Color32 = Color32::from_rgb(30, 40, 54);
/// Фон вторичных кнопок при наведении (`#263244`).
pub const SURFACE_HOVER: Color32 = Color32::from_rgb(38, 50, 68);
/// Тонкие рамки (`#2A3444`).
pub const BORDER: Color32 = Color32::from_rgb(42, 52, 68);
/// Усиленные рамки/разделители (`#38465C`).
pub const BORDER_STRONG: Color32 = Color32::from_rgb(56, 70, 92);
/// Основной акцент — бирюзовый (`#2DD4BF`).
pub const ACCENT: Color32 = Color32::from_rgb(45, 212, 191);
/// Акцент при наведении (`#5EEAD4`).
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(94, 234, 212);
/// Акцент при нажатии (`#14B8A6`).
pub const ACCENT_ACTIVE: Color32 = Color32::from_rgb(20, 184, 166);
/// Тёмный текст на акцентной кнопке (`#06231F`).
pub const ACCENT_DARK: Color32 = Color32::from_rgb(6, 35, 31);
/// Дополнительный акцент — индиго (`#6366F1`).
pub const INDIGO: Color32 = Color32::from_rgb(99, 102, 241);
/// Семантический зелёный (`#22C55E`).
pub const GREEN: Color32 = Color32::from_rgb(34, 197, 94);
/// Семантический жёлтый (`#F59E0B`).
pub const YELLOW: Color32 = Color32::from_rgb(245, 158, 11);
/// Семантический красный (`#EF4444`).
pub const RED: Color32 = Color32::from_rgb(239, 68, 68);
/// Более светлый красный для текста ошибок (`#F87171`).
pub const RED_SOFT: Color32 = Color32::from_rgb(248, 113, 113);
/// Семантический серый (`#64748B`).
pub const GRAY: Color32 = Color32::from_rgb(100, 116, 139);
/// Основной цвет текста (`#E6EDF7`).
pub const TEXT: Color32 = Color32::from_rgb(230, 237, 247);
/// Приглушённый, но читаемый текст (`#CBD5E1`).
pub const TEXT_SOFT: Color32 = Color32::from_rgb(203, 213, 225);
/// Вторичный текст (`#94A3B8`).
pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
/// Самый тихий текст (`#64748B`).
pub const TEXT_DIM: Color32 = Color32::from_rgb(100, 116, 139);

/// Цвет egui для смыслового статуса.
pub fn status_color(status: StatusColor) -> Color32 {
    let [r, g, b] = status.rgb();
    Color32::from_rgb(r, g, b)
}

/// Полупрозрачный вариант цвета (для мягких подложек и рамок).
pub fn tint(color: Color32, alpha: f32) -> Color32 {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
}

fn build_visuals() -> egui::Visuals {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = BG_DEEP;
    visuals.faint_bg_color = CARD_ALT;
    visuals.text_edit_bg_color = Some(BG_DEEP);
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = ACCENT;
    visuals.warn_fg_color = YELLOW;
    visuals.error_fg_color = RED;
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(10);
    visuals.button_frame = true;
    visuals.selection.bg_fill = tint(ACCENT, 0.28);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);

    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = CARD;
    widgets.noninteractive.weak_bg_fill = CARD;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.noninteractive.corner_radius = CornerRadius::same(8);
    widgets.noninteractive.expansion = 0.0;

    widgets.inactive.bg_fill = SURFACE;
    widgets.inactive.weak_bg_fill = SURFACE;
    widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_SOFT);
    widgets.inactive.corner_radius = CornerRadius::same(8);
    widgets.inactive.expansion = 0.0;

    widgets.hovered.bg_fill = SURFACE_HOVER;
    widgets.hovered.weak_bg_fill = SURFACE_HOVER;
    widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.hovered.corner_radius = CornerRadius::same(8);
    widgets.hovered.expansion = 0.0;

    widgets.active.bg_fill = SURFACE_HOVER;
    widgets.active.weak_bg_fill = SURFACE_HOVER;
    widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    widgets.active.corner_radius = CornerRadius::same(8);
    widgets.active.expansion = 0.0;

    widgets.open = widgets.hovered;
    visuals
}

/// Применяет тёмную палитру, скругления, отступы и размеры шрифтов Perehod.
pub fn setup_style(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.all_styles_mut(|style| {
        style.visuals = build_visuals();
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.spacing.menu_margin = Margin::same(8);
        style.spacing.window_margin = Margin::same(14);
        style.spacing.interact_size = egui::vec2(40.0, 30.0);
        style.spacing.combo_width = 150.0;

        use egui::{FontFamily, FontId, TextStyle};
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(12.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(24.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        );
    });
}

/// Карточка-секция: скруглённый блок `#1A2230` с тонкой рамкой `#2A3444`.
pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
}

/// Карточка с цветным акцентом (рамка и лёгкая тонировка фона).
pub fn accent_card<R>(
    ui: &mut Ui,
    accent: Color32,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    let fill = blend(CARD, accent, 0.06);
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, tint(accent, 0.55)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
}

/// Смешивает два цвета в пропорции `t` (0.0 — `base`, 1.0 — `overlay`).
pub fn blend(base: Color32, overlay: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix =
        |a: u8, b: u8| -> u8 { (f32::from(a) + (f32::from(b) - f32::from(a)) * t).round() as u8 };
    Color32::from_rgb(
        mix(base.r(), overlay.r()),
        mix(base.g(), overlay.g()),
        mix(base.b(), overlay.b()),
    )
}

/// Цветная точка-индикатор статуса.
pub fn status_dot(ui: &mut Ui, status: StatusColor, diameter: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(diameter), Sense::hover());
    if ui.is_rect_visible(rect) {
        let color = status_color(status);
        ui.painter()
            .circle_filled(rect.center(), diameter / 2.0, color);
        ui.painter().circle_stroke(
            rect.center(),
            diameter / 2.0,
            Stroke::new(1.0, Color32::from_black_alpha(90)),
        );
    }
    response
}

/// Маленькая цветная плашка-«пилюля» (метка, счётчик, статус).
pub fn pill(ui: &mut Ui, label: impl Into<String>, color: Color32) -> Response {
    let label = label.into();
    Frame::new()
        .fill(tint(color, 0.14))
        .stroke(Stroke::new(1.0, tint(color, 0.42)))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(12.0).color(color));
        })
        .response
}

/// Плашка статуса по смыслу [`StatusColor`].
pub fn status_badge(ui: &mut Ui, label: &str, status: StatusColor) -> Response {
    pill(ui, label, status_color(status))
}

/// Плашка статуса с цветной точкой (для шапки экрана).
pub fn status_pill(ui: &mut Ui, label: &str, status: StatusColor) -> Response {
    let color = status_color(status);
    Frame::new()
        .fill(tint(color, 0.12))
        .stroke(Stroke::new(1.0, tint(color, 0.40)))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(12, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 7.0;
                status_dot(ui, status, 8.0);
                ui.label(RichText::new(label).size(13.0).color(color));
            });
        })
        .response
}

/// Заголовок секции/карточки (16 px, яркий).
pub fn section_title(ui: &mut Ui, title: &str) -> Response {
    ui.label(RichText::new(title).size(16.0).color(TEXT))
}

/// Мелкая подпись-пояснение (12 px, приглушённая).
pub fn caption(ui: &mut Ui, text: &str) -> Response {
    ui.label(RichText::new(text).size(12.0).color(TEXT_MUTED))
}

/// Стиль кнопки Perehod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    /// Главное действие: бирюзовая заливка, тёмный текст.
    Primary,
    /// Вторичное действие: тёмная заливка и рамка.
    Secondary,
    /// Опасное действие: красная рамка и текст (например, «Стоп»).
    Danger,
    /// Тихая кнопка без рамки (закрыть/очистить).
    Ghost,
}

/// Кнопка в едином стиле Perehod с hover/active/disabled-состояниями.
pub fn button(
    ui: &mut Ui,
    label: &str,
    style: ButtonStyle,
    enabled: bool,
    min_size: Vec2,
) -> Response {
    let (font_size, pad_x, pad_y) = match style {
        ButtonStyle::Primary => (15.0, 20.0, 10.0),
        ButtonStyle::Secondary => (13.5, 14.0, 8.0),
        ButtonStyle::Danger => (13.5, 14.0, 8.0),
        ButtonStyle::Ghost => (12.5, 8.0, 4.0),
    };
    let (bg, hover_bg, active_bg, text_color, border) = match style {
        ButtonStyle::Primary => {
            if enabled {
                (ACCENT, ACCENT_HOVER, ACCENT_ACTIVE, ACCENT_DARK, None)
            } else {
                (
                    tint(ACCENT, 0.18),
                    tint(ACCENT, 0.18),
                    tint(ACCENT, 0.18),
                    TEXT_DIM,
                    None,
                )
            }
        }
        ButtonStyle::Secondary => {
            if enabled {
                (
                    SURFACE,
                    SURFACE_HOVER,
                    blend(SURFACE_HOVER, ACCENT, 0.12),
                    TEXT_SOFT,
                    Some(Stroke::new(1.0, BORDER)),
                )
            } else {
                (
                    CARD_ALT,
                    CARD_ALT,
                    CARD_ALT,
                    TEXT_DIM,
                    Some(Stroke::new(1.0, tint(BORDER, 0.6))),
                )
            }
        }
        ButtonStyle::Danger => {
            if enabled {
                (
                    tint(RED, 0.08),
                    tint(RED, 0.18),
                    tint(RED, 0.26),
                    RED_SOFT,
                    Some(Stroke::new(1.0, tint(RED, 0.55))),
                )
            } else {
                (
                    tint(RED, 0.04),
                    tint(RED, 0.04),
                    tint(RED, 0.04),
                    TEXT_DIM,
                    Some(Stroke::new(1.0, tint(BORDER, 0.6))),
                )
            }
        }
        ButtonStyle::Ghost => {
            if enabled {
                (
                    Color32::TRANSPARENT,
                    SURFACE,
                    SURFACE_HOVER,
                    TEXT_MUTED,
                    None,
                )
            } else {
                (
                    Color32::TRANSPARENT,
                    Color32::TRANSPARENT,
                    Color32::TRANSPARENT,
                    TEXT_DIM,
                    None,
                )
            }
        }
    };

    let font = FontId::proportional(font_size);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, text_color);
    let desired = Vec2::new(
        (galley.size().x + pad_x * 2.0).max(min_size.x),
        (galley.size().y + pad_y * 2.0).max(min_size.y),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(desired, sense);
    let response = if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    };
    if ui.is_rect_visible(rect) {
        let fill = if !enabled {
            bg
        } else if response.is_pointer_button_down_on() {
            active_bg
        } else if response.hovered() {
            hover_bg
        } else {
            bg
        };
        if fill != Color32::TRANSPARENT {
            ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
        }
        if let Some(stroke) = border {
            ui.painter()
                .rect_stroke(rect, CornerRadius::same(8), stroke, StrokeKind::Inside);
        }
        let pos = egui::pos2(
            rect.center().x - galley.size().x / 2.0,
            rect.center().y - galley.size().y / 2.0,
        );
        ui.painter().galley(pos, galley, text_color);
    }
    response
}

/// Акцентная кнопка главного действия.
pub fn primary_button(ui: &mut Ui, label: &str, enabled: bool, min_size: Vec2) -> Response {
    button(ui, label, ButtonStyle::Primary, enabled, min_size)
}

/// Вторичная кнопка с рамкой.
pub fn secondary_button(ui: &mut Ui, label: &str, enabled: bool, min_size: Vec2) -> Response {
    button(ui, label, ButtonStyle::Secondary, enabled, min_size)
}

/// Опасное действие: красная рамка и текст.
pub fn danger_button(ui: &mut Ui, label: &str, enabled: bool, min_size: Vec2) -> Response {
    button(ui, label, ButtonStyle::Danger, enabled, min_size)
}

/// Мини-карточка метрики: заголовок, крупное значение и подпись.
pub fn metric_card(ui: &mut Ui, width: f32, title: &str, value: &str, hint: &str, accent: Color32) {
    ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        Frame::new()
            .fill(BG_DEEP)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width((width - 24.0).max(40.0));
                ui.label(RichText::new(title).size(11.5).color(TEXT_MUTED));
                ui.add_space(4.0);
                ui.label(RichText::new(value).size(18.0).color(accent));
                if !hint.is_empty() {
                    ui.add_space(3.0);
                    ui.label(RichText::new(hint).size(11.5).color(TEXT_DIM));
                }
            });
    });
}

/// Переключатель-тумблер (включено/выключено).
pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let (rect, mut response) = ui.allocate_exact_size(egui::vec2(42.0, 24.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_with_time(response.id, *on, 0.12);
        let mix = |a: u8, b: u8| -> u8 {
            (f32::from(a) + (f32::from(b) - f32::from(a)) * t).round() as u8
        };
        let track = Color32::from_rgb(mix(51, 45), mix(65, 212), mix(85, 191));
        ui.painter()
            .rect_filled(rect, CornerRadius::same(12), track);
        if response.hovered() {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(12),
                Stroke::new(1.0, ACCENT_HOVER),
                StrokeKind::Inside,
            );
        }
        let radius = rect.height() / 2.0 - 3.0;
        let left = rect.left() + rect.height() / 2.0;
        let right = rect.right() - rect.height() / 2.0;
        let cx = left + (right - left) * t;
        ui.painter()
            .circle_filled(egui::pos2(cx, rect.center().y), radius, Color32::WHITE);
    }
    response
}

/// Сегментированный переключатель; возвращает индекс нажатого сегмента.
pub fn segmented(ui: &mut Ui, options: &[&str], selected: usize, enabled: bool) -> Option<usize> {
    let mut clicked = None;
    Frame::new()
        .fill(BG_DEEP)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (index, label) in options.iter().enumerate() {
                    let is_selected = index == selected;
                    let probe = ui.painter().layout_no_wrap(
                        (*label).to_owned(),
                        FontId::proportional(13.5),
                        TEXT_SOFT,
                    );
                    let width = (probe.size().x + 28.0).max(76.0);
                    let sense = if enabled {
                        Sense::click()
                    } else {
                        Sense::hover()
                    };
                    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 32.0), sense);
                    let response = if enabled {
                        response.on_hover_cursor(CursorIcon::PointingHand)
                    } else {
                        response
                    };
                    if ui.is_rect_visible(rect) {
                        let bg = if is_selected {
                            ACCENT
                        } else if enabled && response.hovered() {
                            SURFACE
                        } else {
                            Color32::TRANSPARENT
                        };
                        if bg != Color32::TRANSPARENT {
                            ui.painter().rect_filled(rect, CornerRadius::same(7), bg);
                        }
                        let color = if is_selected {
                            ACCENT_DARK
                        } else if !enabled {
                            TEXT_DIM
                        } else {
                            TEXT_SOFT
                        };
                        let galley = ui.painter().layout_no_wrap(
                            (*label).to_owned(),
                            FontId::proportional(13.5),
                            color,
                        );
                        let pos = egui::pos2(
                            rect.center().x - galley.size().x / 2.0,
                            rect.center().y - galley.size().y / 2.0,
                        );
                        ui.painter().galley(pos, galley, color);
                    }
                    if enabled && response.clicked() && !is_selected {
                        clicked = Some(index);
                    }
                }
            });
        });
    clicked
}
