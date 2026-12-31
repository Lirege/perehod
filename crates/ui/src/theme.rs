//! Две палитры Perehod (тёмная и светлая) и переиспользуемые элементы интерфейса (egui 0.38).
//!
//! Активная палитра хранится в данных `egui::Context` и устанавливается
//! [`setup_style`]. Все помощники ([`card`], [`accent_card`], [`pill`], [`status_badge`],
//! [`status_pill`], [`section_title`], [`caption`], [`button`], [`primary_button`],
//! [`secondary_button`], [`danger_button`], [`metric_card`], [`toggle`], [`segmented`])
//! берут цвета из активной палитры, поэтому переключение темы применяется сразу.
//!
//! Тёмная палитра сохраняет прежний вид: фон `#0F141B`, карточки `#1A2230`,
//! акцент `#2DD4BF`. Светлая: фон `#F3F5F9`, сайдбар/карточки `#FFFFFF`,
//! рамки `#D6DEE9`, текст `#0F172A`, акцент `#0F766E` (hover `#0E7A70`),
//! семантика: зелёный `#15803D`, янтарный `#B45309`, красный `#B91C1C`, серый `#64748B`.
//! С M6.1 доступны 4 акцента (Teal/Violet/Blue/Amber) для обеих тем.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontId, Frame, InnerResponse, Layout, Margin,
    Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2,
};

use crate::settings::{system_theme, Accent, ThemeMode};
use crate::view_model::StatusColor;

/// Полный набор цветовых ролей интерфейса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// `true` для светлой палитры.
    pub is_light: bool,
    /// Основной фон окна.
    pub bg: Color32,
    /// Самый глубокий фон: поля ввода и вложенные блоки.
    pub bg_deep: Color32,
    /// Фон боковой панели.
    pub sidebar: Color32,
    /// Фон панелей/шапки.
    pub panel: Color32,
    /// Фон карточек.
    pub card: Color32,
    /// Альтернативный фон карточек.
    pub card_alt: Color32,
    /// Фон вторичных кнопок и наведения.
    pub surface: Color32,
    /// Фон вторичных кнопок при наведении.
    pub surface_hover: Color32,
    /// Тонкие рамки.
    pub border: Color32,
    /// Усиленные рамки/разделители.
    pub border_strong: Color32,
    /// Основной акцент.
    pub accent: Color32,
    /// Акцент при наведении.
    pub accent_hover: Color32,
    /// Акцент при нажатии.
    pub accent_active: Color32,
    /// Текст/графика на акцентной заливке.
    pub accent_dark: Color32,
    /// Дополнительный акцент (индиго).
    pub indigo: Color32,
    /// Семантический зелёный.
    pub green: Color32,
    /// Семантический жёлтый/янтарный.
    pub yellow: Color32,
    /// Семантический красный.
    pub red: Color32,
    /// Более мягкий красный для текста ошибок.
    pub red_soft: Color32,
    /// Семантический серый.
    pub gray: Color32,
    /// Основной цвет текста.
    pub text: Color32,
    /// Приглушённый, но читаемый текст.
    pub text_soft: Color32,
    /// Вторичный текст.
    pub text_muted: Color32,
    /// Самый тихий текст.
    pub text_dim: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

impl Palette {
    /// Тёмная палитра (вид M1–M4).
    pub const DARK: Palette = Palette {
        is_light: false,
        bg: rgb(15, 20, 27),
        bg_deep: rgb(11, 15, 21),
        sidebar: rgb(13, 18, 26),
        panel: rgb(18, 24, 33),
        card: rgb(26, 34, 48),
        card_alt: rgb(21, 28, 40),
        surface: rgb(30, 40, 54),
        surface_hover: rgb(38, 50, 68),
        border: rgb(42, 52, 68),
        border_strong: rgb(56, 70, 92),
        accent: rgb(45, 212, 191),
        accent_hover: rgb(94, 234, 212),
        accent_active: rgb(20, 184, 166),
        accent_dark: rgb(6, 35, 31),
        indigo: rgb(99, 102, 241),
        green: rgb(34, 197, 94),
        yellow: rgb(245, 158, 11),
        red: rgb(239, 68, 68),
        red_soft: rgb(248, 113, 113),
        gray: rgb(100, 116, 139),
        text: rgb(230, 237, 247),
        text_soft: rgb(203, 213, 225),
        text_muted: rgb(148, 163, 184),
        text_dim: rgb(100, 116, 139),
    };

    /// Светлая палитра.
    pub const LIGHT: Palette = Palette {
        is_light: true,
        bg: rgb(243, 245, 249),
        bg_deep: rgb(238, 242, 247),
        sidebar: rgb(255, 255, 255),
        panel: rgb(255, 255, 255),
        card: rgb(255, 255, 255),
        card_alt: rgb(248, 250, 252),
        surface: rgb(241, 245, 249),
        surface_hover: rgb(226, 232, 240),
        border: rgb(214, 222, 233),
        border_strong: rgb(184, 196, 212),
        accent: rgb(15, 118, 110),
        // Hover затемнён относительно spec M5 (#0D9488), чтобы белый текст на
        // заливке держал контраст ≥ 4.5:1 (M6.1).
        accent_hover: rgb(14, 122, 112),
        accent_active: rgb(17, 94, 89),
        accent_dark: rgb(255, 255, 255),
        indigo: rgb(79, 70, 229),
        green: rgb(21, 128, 61),
        yellow: rgb(180, 83, 9),
        red: rgb(185, 28, 28),
        red_soft: rgb(185, 28, 28),
        gray: rgb(100, 116, 139),
        text: rgb(15, 23, 42),
        text_soft: rgb(30, 41, 59),
        text_muted: rgb(100, 116, 139),
        text_dim: rgb(100, 116, 139),
    };

    /// Цвет egui для смыслового статуса в этой палитре.
    pub fn status_color(&self, status: StatusColor) -> Color32 {
        match status {
            StatusColor::Green => self.green,
            StatusColor::Yellow => self.yellow,
            StatusColor::Gray => self.gray,
            StatusColor::Red => self.red,
        }
    }

    /// Тёмная палитра с выбранным акцентом.
    pub const fn dark_with_accent(accent: Accent) -> Palette {
        let mut palette = Palette::DARK;
        let (normal, hover, active, on_accent) = dark_accent_colors(accent);
        palette.accent = normal;
        palette.accent_hover = hover;
        palette.accent_active = active;
        palette.accent_dark = on_accent;
        palette
    }

    /// Светлая палитра с выбранным акцентом.
    pub const fn light_with_accent(accent: Accent) -> Palette {
        let mut palette = Palette::LIGHT;
        let (normal, hover, active, on_accent) = light_accent_colors(accent);
        palette.accent = normal;
        palette.accent_hover = hover;
        palette.accent_active = active;
        palette.accent_dark = on_accent;
        palette
    }

    /// Палитра темы с выбранным акцентом.
    pub const fn for_theme(theme: Theme, accent: Accent) -> Palette {
        match theme {
            Theme::Dark => Palette::dark_with_accent(accent),
            Theme::Light => Palette::light_with_accent(accent),
        }
    }
}

/// Цвета акцента для тёмной темы: `(accent, accent_hover, accent_active, текст на акценте)`.
const fn dark_accent_colors(accent: Accent) -> (Color32, Color32, Color32, Color32) {
    match accent {
        Accent::Teal => (
            rgb(45, 212, 191),
            rgb(94, 234, 212),
            rgb(20, 184, 166),
            rgb(6, 35, 31),
        ),
        Accent::Violet => (
            rgb(167, 139, 250),
            rgb(196, 181, 253),
            rgb(139, 92, 246),
            rgb(18, 8, 31),
        ),
        Accent::Blue => (
            rgb(96, 165, 250),
            rgb(147, 197, 253),
            rgb(59, 130, 246),
            rgb(10, 27, 51),
        ),
        Accent::Amber => (
            rgb(251, 191, 36),
            rgb(252, 211, 77),
            rgb(245, 158, 11),
            rgb(43, 26, 2),
        ),
    }
}

/// Цвета акцента для светлой темы (контраст текста на заливке ≥ 4.5:1).
const fn light_accent_colors(accent: Accent) -> (Color32, Color32, Color32, Color32) {
    match accent {
        Accent::Teal => (
            rgb(15, 118, 110),
            rgb(14, 122, 112),
            rgb(17, 94, 89),
            rgb(255, 255, 255),
        ),
        Accent::Violet => (
            rgb(109, 40, 217),
            rgb(124, 58, 237),
            rgb(91, 33, 182),
            rgb(255, 255, 255),
        ),
        Accent::Blue => (
            rgb(29, 78, 216),
            rgb(37, 99, 235),
            rgb(30, 64, 175),
            rgb(255, 255, 255),
        ),
        Accent::Amber => (
            rgb(180, 83, 9),
            rgb(146, 64, 14),
            rgb(120, 53, 15),
            rgb(255, 255, 255),
        ),
    }
}

/// Разрешённая тема оформления (конкретная палитра).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    /// Тёмная палитра.
    #[default]
    Dark,
    /// Светлая палитра.
    Light,
}

impl Theme {
    /// Разрешает выбранный режим в конкретную тему с учётом темы Windows.
    pub fn resolve(mode: ThemeMode, system_is_light: bool) -> Theme {
        match mode {
            ThemeMode::Dark => Theme::Dark,
            ThemeMode::Light => Theme::Light,
            ThemeMode::System => {
                if system_is_light {
                    Theme::Light
                } else {
                    Theme::Dark
                }
            }
        }
    }

    /// Разрешает выбранный режим, читая тему Windows (`System`).
    pub fn from_mode(mode: ThemeMode) -> Theme {
        let system_is_light = system_theme() == ThemeMode::Light;
        Theme::resolve(mode, system_is_light)
    }

    /// Палитра темы (акцент по умолчанию — бирюзовый).
    pub fn palette(self) -> Palette {
        match self {
            Theme::Dark => Palette::DARK,
            Theme::Light => Palette::LIGHT,
        }
    }

    /// Палитра темы с выбранным акцентом.
    pub fn palette_with(self, accent: Accent) -> Palette {
        Palette::for_theme(self, accent)
    }

    /// Светлая ли тема.
    pub fn is_light(self) -> bool {
        matches!(self, Theme::Light)
    }
}

const PALETTE_ID: &str = "perehod.active_palette";

/// Активная палитра из данных `egui::Context` (по умолчанию тёмная).
pub fn palette(ctx: &egui::Context) -> Palette {
    ctx.data(|data| data.get_temp::<Palette>(egui::Id::unique(PALETTE_ID)))
        .unwrap_or(Palette::DARK)
}

/// Запоминает активную палитру в контексте egui (акцент по умолчанию — бирюзовый).
pub fn set_active_palette(ctx: &egui::Context, theme: Theme) {
    set_active_palette_with_accent(ctx, theme, Accent::Teal);
}

/// Запоминает активную палитру с выбранным акцентом в контексте egui.
pub fn set_active_palette_with_accent(ctx: &egui::Context, theme: Theme, accent: Accent) {
    ctx.data_mut(|data| {
        data.insert_temp(egui::Id::unique(PALETTE_ID), theme.palette_with(accent));
    });
}

/// Цвет egui для смыслового статуса в активной палитре.
pub fn status_color(ctx: &egui::Context, status: StatusColor) -> Color32 {
    palette(ctx).status_color(status)
}

/// Полупрозрачный вариант цвета (для мягких подложек и рамок).
pub fn tint(color: Color32, alpha: f32) -> Color32 {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
}

fn build_visuals(palette: &Palette, theme: Theme) -> egui::Visuals {
    let mut visuals = if theme.is_light() {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    visuals.dark_mode = theme == Theme::Dark;
    visuals.panel_fill = palette.bg;
    visuals.window_fill = palette.panel;
    visuals.extreme_bg_color = palette.bg_deep;
    visuals.faint_bg_color = palette.card_alt;
    visuals.text_edit_bg_color = Some(palette.bg_deep);
    visuals.override_text_color = Some(palette.text);
    visuals.hyperlink_color = palette.accent;
    visuals.warn_fg_color = palette.yellow;
    visuals.error_fg_color = palette.red;
    visuals.window_stroke = Stroke::new(1.0, palette.border);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(10);
    visuals.button_frame = true;
    visuals.selection.bg_fill = tint(palette.accent, 0.28);
    visuals.selection.stroke = Stroke::new(1.0, palette.accent);

    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = palette.card;
    widgets.noninteractive.weak_bg_fill = palette.card;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, palette.border);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, palette.text);
    widgets.noninteractive.corner_radius = CornerRadius::same(8);
    widgets.noninteractive.expansion = 0.0;

    widgets.inactive.bg_fill = palette.surface;
    widgets.inactive.weak_bg_fill = palette.surface;
    widgets.inactive.bg_stroke = Stroke::new(1.0, palette.border);
    widgets.inactive.fg_stroke = Stroke::new(1.0, palette.text_soft);
    widgets.inactive.corner_radius = CornerRadius::same(8);
    widgets.inactive.expansion = 0.0;

    widgets.hovered.bg_fill = palette.surface_hover;
    widgets.hovered.weak_bg_fill = palette.surface_hover;
    widgets.hovered.bg_stroke = Stroke::new(1.0, palette.border_strong);
    widgets.hovered.fg_stroke = Stroke::new(1.0, palette.text);
    widgets.hovered.corner_radius = CornerRadius::same(8);
    widgets.hovered.expansion = 0.0;

    widgets.active.bg_fill = palette.surface_hover;
    widgets.active.weak_bg_fill = palette.surface_hover;
    widgets.active.bg_stroke = Stroke::new(1.0, palette.accent);
    widgets.active.fg_stroke = Stroke::new(1.0, palette.text);
    widgets.active.corner_radius = CornerRadius::same(8);
    widgets.active.expansion = 0.0;

    widgets.open = widgets.hovered;
    visuals
}

/// Применяет палитру (акцент по умолчанию — бирюзовый), скругления, отступы и шрифты Perehod.
pub fn setup_style(ctx: &egui::Context, theme: Theme) {
    setup_style_with_accent(ctx, theme, Accent::Teal);
}

/// Применяет палитру с выбранным акцентом, скругления, отступы и размеры шрифтов Perehod.
pub fn setup_style_with_accent(ctx: &egui::Context, theme: Theme, accent: Accent) {
    set_active_palette_with_accent(ctx, theme, accent);
    ctx.set_theme(if theme.is_light() {
        egui::ThemePreference::Light
    } else {
        egui::ThemePreference::Dark
    });
    let palette = theme.palette_with(accent);
    ctx.all_styles_mut(|style| {
        style.visuals = build_visuals(&palette, theme);
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.spacing.menu_margin = Margin::same(8);
        style.spacing.window_margin = Margin::same(14);
        style.spacing.interact_size = egui::vec2(40.0, 30.0);
        style.spacing.combo_width = 150.0;
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = true;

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

/// Карточка-секция: скруглённый блок с тонкой рамкой.
pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    let p = palette(ui.ctx());
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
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
    let p = palette(ui.ctx());
    let fill = blend(p.card, accent, 0.06);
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
        let color = status_color(ui.ctx(), status);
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
    pill(ui, label, status_color(ui.ctx(), status))
}

/// Плашка статуса с цветной точкой (для шапки экрана).
pub fn status_pill(ui: &mut Ui, label: &str, status: StatusColor) -> Response {
    let color = status_color(ui.ctx(), status);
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
    let p = palette(ui.ctx());
    ui.label(RichText::new(title).size(16.0).color(p.text))
}

/// Мелкая подпись-пояснение (12 px, приглушённая).
pub fn caption(ui: &mut Ui, text: &str) -> Response {
    let p = palette(ui.ctx());
    ui.label(RichText::new(text).size(12.0).color(p.text_muted))
}

/// Стиль кнопки Perehod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    /// Главное действие: акцентная заливка, контрастный текст.
    Primary,
    /// Вторичное действие: заливка и рамка.
    Secondary,
    /// Опасное действие: красная рамка и текст (например, «Остановить обход»).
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
    let p = palette(ui.ctx());
    let (font_size, pad_x, pad_y) = match style {
        ButtonStyle::Primary => (15.0, 20.0, 10.0),
        ButtonStyle::Secondary => (13.5, 14.0, 8.0),
        ButtonStyle::Danger => (13.5, 14.0, 8.0),
        ButtonStyle::Ghost => (12.5, 8.0, 4.0),
    };
    let (bg, hover_bg, active_bg, text_color, border) = match style {
        ButtonStyle::Primary => {
            if enabled {
                (
                    p.accent,
                    p.accent_hover,
                    p.accent_active,
                    p.accent_dark,
                    None,
                )
            } else {
                (
                    tint(p.accent, 0.18),
                    tint(p.accent, 0.18),
                    tint(p.accent, 0.18),
                    p.text_dim,
                    None,
                )
            }
        }
        ButtonStyle::Secondary => {
            if enabled {
                (
                    p.surface,
                    p.surface_hover,
                    blend(p.surface_hover, p.accent, 0.12),
                    p.text_soft,
                    Some(Stroke::new(1.0, p.border)),
                )
            } else {
                (
                    p.card_alt,
                    p.card_alt,
                    p.card_alt,
                    p.text_dim,
                    Some(Stroke::new(1.0, tint(p.border, 0.6))),
                )
            }
        }
        ButtonStyle::Danger => {
            if enabled {
                (
                    tint(p.red, 0.08),
                    tint(p.red, 0.18),
                    tint(p.red, 0.26),
                    p.red_soft,
                    Some(Stroke::new(1.0, tint(p.red, 0.55))),
                )
            } else {
                (
                    tint(p.red, 0.04),
                    tint(p.red, 0.04),
                    tint(p.red, 0.04),
                    p.text_dim,
                    Some(Stroke::new(1.0, tint(p.border, 0.6))),
                )
            }
        }
        ButtonStyle::Ghost => {
            if enabled {
                (
                    Color32::TRANSPARENT,
                    p.surface,
                    p.surface_hover,
                    p.text_muted,
                    None,
                )
            } else {
                (
                    Color32::TRANSPARENT,
                    Color32::TRANSPARENT,
                    Color32::TRANSPARENT,
                    p.text_dim,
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
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label.to_owned()));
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
        if response.has_focus() {
            let focus_color = if matches!(style, ButtonStyle::Primary) {
                p.accent_dark
            } else {
                p.accent
            };
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(8),
                Stroke::new(2.0, focus_color),
                StrokeKind::Inside,
            );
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
    let p = palette(ui.ctx());
    ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        Frame::new()
            .fill(p.bg_deep)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width((width - 24.0).max(40.0));
                ui.label(RichText::new(title).size(11.5).color(p.text_muted));
                ui.add_space(4.0);
                ui.label(RichText::new(value).size(18.0).color(accent));
                if !hint.is_empty() {
                    ui.add_space(3.0);
                    ui.label(RichText::new(hint).size(11.5).color(p.text_dim));
                }
            });
    });
}

/// Переключатель-тумблер (включено/выключено).
pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    toggle_with_enabled(ui, on, true)
}

/// Переключатель-тумблер с возможностью заблокировать взаимодействие.
pub fn toggle_with_enabled(ui: &mut Ui, on: &mut bool, enabled: bool) -> Response {
    let p = palette(ui.ctx());
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut response) = ui.allocate_exact_size(egui::vec2(42.0, 24.0), sense);
    if enabled && response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let response = if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    };
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::CheckBox,
            enabled,
            *on,
            if *on {
                "Включено"
            } else {
                "Выключено"
            },
        )
    });
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_with_time(response.id, *on, 0.12);
        let off = if p.is_light {
            rgb(100, 116, 139)
        } else {
            rgb(51, 65, 85)
        };
        let track = if enabled {
            blend(off, p.accent, t)
        } else {
            blend(p.card_alt, p.border_strong, 0.5)
        };
        ui.painter()
            .rect_filled(rect, CornerRadius::same(12), track);
        if enabled && response.hovered() {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(12),
                Stroke::new(1.0, p.accent_hover),
                StrokeKind::Inside,
            );
        }
        let radius = rect.height() / 2.0 - 3.0;
        let left = rect.left() + rect.height() / 2.0;
        let right = rect.right() - rect.height() / 2.0;
        let cx = left + (right - left) * t;
        ui.painter().circle_filled(
            egui::pos2(cx, rect.center().y),
            radius,
            if enabled { Color32::WHITE } else { p.surface },
        );
        if response.has_focus() {
            ui.painter().rect_stroke(
                rect.expand(2.0),
                CornerRadius::same(14),
                Stroke::new(2.0, p.accent),
                StrokeKind::Inside,
            );
        }
    }
    response
}

/// Сегментированный переключатель; возвращает индекс нажатого сегмента.
pub fn segmented(ui: &mut Ui, options: &[&str], selected: usize, enabled: bool) -> Option<usize> {
    segmented_with_disabled(ui, options, selected, enabled, &[])
}

/// Сегментированный переключатель с отдельными заблокированными сегментами:
/// `disabled` — пары `(индекс, подсказка при наведении)`.
pub fn segmented_with_disabled(
    ui: &mut Ui,
    options: &[&str],
    selected: usize,
    enabled: bool,
    disabled: &[(usize, &str)],
) -> Option<usize> {
    let p = palette(ui.ctx());
    let mut clicked = None;
    Frame::new()
        .fill(p.bg_deep)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (index, label) in options.iter().enumerate() {
                    let is_selected = index == selected;
                    let disabled_hint = disabled
                        .iter()
                        .find(|(disabled_index, _)| *disabled_index == index)
                        .map(|(_, hint)| *hint);
                    let item_enabled = enabled && disabled_hint.is_none();
                    let probe = ui.painter().layout_no_wrap(
                        (*label).to_owned(),
                        FontId::proportional(13.5),
                        p.text_soft,
                    );
                    let width = (probe.size().x + 28.0).max(76.0);
                    let sense = if item_enabled {
                        Sense::click()
                    } else {
                        Sense::hover()
                    };
                    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 32.0), sense);
                    let response = if item_enabled {
                        response.on_hover_cursor(CursorIcon::PointingHand)
                    } else if let Some(hint) = disabled_hint {
                        response.on_hover_text(hint)
                    } else {
                        response
                    };
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::Role::RadioButton,
                            item_enabled,
                            is_selected,
                            *label,
                        )
                    });
                    if ui.is_rect_visible(rect) {
                        let bg = if is_selected {
                            p.accent
                        } else if item_enabled && response.hovered() {
                            p.surface
                        } else {
                            Color32::TRANSPARENT
                        };
                        if bg != Color32::TRANSPARENT {
                            ui.painter().rect_filled(rect, CornerRadius::same(7), bg);
                        }
                        let color = if is_selected {
                            p.accent_dark
                        } else if !item_enabled {
                            p.text_dim
                        } else {
                            p.text_soft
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
                        if response.has_focus() {
                            ui.painter().rect_stroke(
                                rect,
                                CornerRadius::same(7),
                                Stroke::new(2.0, p.accent),
                                StrokeKind::Inside,
                            );
                        }
                    }
                    if item_enabled && response.clicked() && !is_selected {
                        clicked = Some(index);
                    }
                }
            });
        });
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(color: Color32) -> f32 {
        fn channel(value: u8) -> f32 {
            let c = f32::from(value) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let la = luminance(a);
        let lb = luminance(b);
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    fn assert_palette_roles(p: &Palette, name: &str) {
        let roles = [
            ("bg", p.bg),
            ("bg_deep", p.bg_deep),
            ("sidebar", p.sidebar),
            ("panel", p.panel),
            ("card", p.card),
            ("card_alt", p.card_alt),
            ("surface", p.surface),
            ("surface_hover", p.surface_hover),
            ("border", p.border),
            ("border_strong", p.border_strong),
            ("accent", p.accent),
            ("accent_hover", p.accent_hover),
            ("accent_active", p.accent_active),
            ("accent_dark", p.accent_dark),
            ("indigo", p.indigo),
            ("green", p.green),
            ("yellow", p.yellow),
            ("red", p.red),
            ("red_soft", p.red_soft),
            ("gray", p.gray),
            ("text", p.text),
            ("text_soft", p.text_soft),
            ("text_muted", p.text_muted),
            ("text_dim", p.text_dim),
        ];
        for (role, color) in roles {
            assert_eq!(
                color.a(),
                255,
                "{name}: роль {role} должна быть непрозрачной"
            );
        }
        assert!(
            contrast(p.text, p.bg) >= 7.0,
            "{name}: контраст основного текста и фона {:.2}",
            contrast(p.text, p.bg)
        );
        assert!(
            contrast(p.text, p.card) >= 7.0,
            "{name}: контраст текста и карточки {:.2}",
            contrast(p.text, p.card)
        );
        assert!(
            contrast(p.text_muted, p.card) >= 4.0,
            "{name}: контраст вторичного текста и карточки {:.2}",
            contrast(p.text_muted, p.card)
        );
        assert!(
            contrast(p.accent_dark, p.accent) >= 4.5,
            "{name}: контраст текста на акценте {:.2}",
            contrast(p.accent_dark, p.accent)
        );
        assert!(
            contrast(p.text, p.sidebar) >= 7.0,
            "{name}: контраст текста в сайдбаре {:.2}",
            contrast(p.text, p.sidebar)
        );
        for (role, color) in [
            ("green", p.green),
            ("yellow", p.yellow),
            ("red", p.red),
            ("gray", p.gray),
        ] {
            assert!(
                contrast(color, p.card) >= 3.0,
                "{name}: семантический {role} на карточке {:.2}",
                contrast(color, p.card)
            );
        }
    }

    #[test]
    fn dark_palette_keeps_legacy_colors() {
        let p = Palette::DARK;
        assert!(!p.is_light);
        assert_eq!(p.bg, rgb(15, 20, 27));
        assert_eq!(p.card, rgb(26, 34, 48));
        assert_eq!(p.border, rgb(42, 52, 68));
        assert_eq!(p.accent, rgb(45, 212, 191));
        assert_eq!(p.accent_dark, rgb(6, 35, 31));
        assert_eq!(p.text, rgb(230, 237, 247));
        assert_eq!(p.green, rgb(34, 197, 94));
        assert_eq!(p.yellow, rgb(245, 158, 11));
        assert_eq!(p.red, rgb(239, 68, 68));
        assert_eq!(p.gray, rgb(100, 116, 139));
        assert_palette_roles(&p, "dark");
    }

    #[test]
    fn light_palette_matches_spec_and_contrast() {
        let p = Palette::LIGHT;
        assert!(p.is_light);
        assert_eq!(p.bg, rgb(243, 245, 249));
        assert_eq!(p.sidebar, rgb(255, 255, 255));
        assert_eq!(p.card, rgb(255, 255, 255));
        assert_eq!(p.border, rgb(214, 222, 233));
        assert_eq!(p.text, rgb(15, 23, 42));
        assert_eq!(p.text_dim, rgb(100, 116, 139));
        assert_eq!(p.accent, rgb(15, 118, 110));
        assert_eq!(p.accent_hover, rgb(14, 122, 112));
        assert_eq!(p.accent_dark, rgb(255, 255, 255));
        assert_eq!(p.green, rgb(21, 128, 61));
        assert_eq!(p.yellow, rgb(180, 83, 9));
        assert_eq!(p.red, rgb(185, 28, 28));
        assert_eq!(p.gray, rgb(100, 116, 139));
        assert_palette_roles(&p, "light");
    }

    #[test]
    fn dark_and_light_palettes_differ_and_cover_status_colors() {
        assert_ne!(Palette::DARK, Palette::LIGHT);
        for theme in [Theme::Dark, Theme::Light] {
            let p = theme.palette();
            assert_eq!(p.is_light, theme.is_light());
            let statuses = [
                StatusColor::Green,
                StatusColor::Yellow,
                StatusColor::Gray,
                StatusColor::Red,
            ];
            let colors: Vec<Color32> = statuses.iter().map(|s| p.status_color(*s)).collect();
            assert_eq!(colors[0], p.green);
            assert_eq!(colors[1], p.yellow);
            assert_eq!(colors[2], p.gray);
            assert_eq!(colors[3], p.red);
            for (i, a) in colors.iter().enumerate() {
                for b in &colors[i + 1..] {
                    assert_ne!(a, b, "семантические цвета должны различаться");
                }
            }
        }
        assert_eq!(
            Theme::Dark.palette().status_color(StatusColor::Green),
            Palette::DARK.green
        );
        assert_eq!(
            Theme::Light.palette().status_color(StatusColor::Green),
            Palette::LIGHT.green
        );
    }

    #[test]
    fn theme_resolution_handles_system_mode() {
        assert_eq!(Theme::resolve(ThemeMode::Dark, true), Theme::Dark);
        assert_eq!(Theme::resolve(ThemeMode::Dark, false), Theme::Dark);
        assert_eq!(Theme::resolve(ThemeMode::Light, true), Theme::Light);
        assert_eq!(Theme::resolve(ThemeMode::Light, false), Theme::Light);
        assert_eq!(Theme::resolve(ThemeMode::System, true), Theme::Light);
        assert_eq!(Theme::resolve(ThemeMode::System, false), Theme::Dark);
        assert_eq!(Theme::default(), Theme::Dark);
        assert!(Theme::Light.is_light());
        assert!(!Theme::Dark.is_light());
    }

    #[test]
    fn blend_and_tint_work_for_both_palettes() {
        let p = Palette::LIGHT;
        assert_eq!(blend(p.card, p.accent, 0.0), p.card);
        assert_eq!(blend(p.card, p.accent, 1.0), p.accent);
        let half = blend(p.bg, p.card, 0.5);
        assert!(half.r() > p.bg.r() && half.r() < p.card.r());
        let soft = tint(p.accent, 0.5);
        assert_eq!(soft.a(), 128);
        let [r, g, b, a] = soft.to_srgba_unmultiplied();
        assert_eq!(a, 128);
        // Color32 хранит предумноженные каналы, поэтому при обратном пересчёте возможна ±1.
        assert!(r.abs_diff(p.accent.r()) <= 1);
        assert!(g.abs_diff(p.accent.g()) <= 1);
        assert!(b.abs_diff(p.accent.b()) <= 1);
        assert_eq!(tint(p.accent, 5.0).a(), 255);
        assert_eq!(tint(p.accent, -1.0).a(), 0);
    }

    #[test]
    fn palette_roundtrips_through_egui_context_data() {
        let ctx = egui::Context::default();
        assert_eq!(palette(&ctx), Palette::DARK);
        setup_style(&ctx, Theme::Light);
        assert_eq!(palette(&ctx), Palette::LIGHT);
        assert_eq!(
            status_color(&ctx, StatusColor::Red),
            Palette::LIGHT.status_color(StatusColor::Red)
        );
        setup_style(&ctx, Theme::Dark);
        assert_eq!(palette(&ctx), Palette::DARK);
        setup_style_with_accent(&ctx, Theme::Dark, Accent::Violet);
        assert_eq!(palette(&ctx), Palette::dark_with_accent(Accent::Violet));
        assert_eq!(
            palette(&ctx).accent,
            Palette::dark_with_accent(Accent::Violet).accent
        );
        set_active_palette_with_accent(&ctx, Theme::Light, Accent::Amber);
        assert_eq!(palette(&ctx), Palette::light_with_accent(Accent::Amber));
    }

    #[test]
    fn accent_palettes_cover_all_accents_with_contrast() {
        assert_eq!(Palette::dark_with_accent(Accent::Teal), Palette::DARK);
        assert_eq!(Palette::light_with_accent(Accent::Teal), Palette::LIGHT);
        let mut seen_dark = std::collections::HashSet::new();
        let mut seen_light = std::collections::HashSet::new();
        for accent in Accent::ALL {
            let dark = Palette::dark_with_accent(accent);
            let light = Palette::light_with_accent(accent);
            assert!(!dark.is_light);
            assert!(light.is_light);
            assert!(seen_dark.insert((dark.accent.r(), dark.accent.g(), dark.accent.b())));
            assert!(seen_light.insert((light.accent.r(), light.accent.g(), light.accent.b())));
            for (name, p) in [("dark", &dark), ("light", &light)] {
                assert_palette_roles(p, &format!("{name}/{accent:?}"));
                // Ключевые пары текста на акцентных заливках (включая hover/active).
                for (role, bg) in [
                    ("accent", p.accent),
                    ("accent_hover", p.accent_hover),
                    ("accent_active", p.accent_active),
                ] {
                    let ratio = contrast(p.accent_dark, bg);
                    assert!(
                        ratio >= 4.5,
                        "{name}/{accent:?}: текст на {role} {ratio:.2} < 4.5"
                    );
                }
                // Акцентный текст/графика на карточке и фоне.
                let on_card = contrast(p.accent, p.card);
                assert!(
                    on_card >= 4.5,
                    "{name}/{accent:?}: accent на card {on_card:.2} < 4.5"
                );
                let on_bg = contrast(p.accent, p.bg);
                assert!(
                    on_bg >= 4.0,
                    "{name}/{accent:?}: accent на bg {on_bg:.2} < 4.0"
                );
                let soft_card = contrast(p.text_soft, p.card);
                assert!(
                    soft_card >= 7.0,
                    "{name}/{accent:?}: text_soft на card {soft_card:.2}"
                );
            }
            // Тёмная и светлая палитры одного акцента различаются.
            assert_ne!(dark.accent, light.accent);
        }
    }
}
