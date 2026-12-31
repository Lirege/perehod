//! Графики вкладки «Оптимизация» на `egui::Painter` (без новых крейтов).
//!
//! Все функции рисуют по готовой геометрии из `view_model` (высоты столбиков,
//! точки линии, доли шкал) и дают текстовую альтернативу через AccessKit
//! (`Role::Image` + `alt`).

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Response, Sense, Stroke, StrokeKind,
    Ui, Vec2,
};
use perehod_common::BufferbloatGrade;

use crate::theme;
use crate::view_model;

/// Гистограмма RTT (24 бакета `buckets_ms`), нормализованные высоты `[0, height]`.
pub(crate) fn histogram(
    ui: &mut Ui,
    heights: &[f32],
    color: Color32,
    width: f32,
    height: f32,
    alt: &str,
) -> Response {
    let p = theme::palette(ui.ctx());
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, alt.to_owned()));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter_at(rect);
    let baseline = rect.bottom() - 1.0;
    painter.line_segment(
        [
            Pos2::new(rect.left(), baseline),
            Pos2::new(rect.right(), baseline),
        ],
        Stroke::new(1.0, p.border),
    );
    if heights.is_empty() || width <= 0.0 || height <= 0.0 {
        return response;
    }
    let count = heights.len();
    let gap = if count > 12 { 1.0 } else { 1.5 };
    let bar_width = ((width - gap * (count as f32 - 1.0).max(0.0)) / count as f32).max(1.0);
    for (index, &raw_height) in heights.iter().enumerate() {
        let h = raw_height.clamp(0.0, (height - 2.0).max(0.0));
        if h <= 0.0 {
            continue;
        }
        let x = rect.left() + index as f32 * (bar_width + gap);
        let bar = Rect::from_min_max(
            Pos2::new(x, baseline - h),
            Pos2::new((x + bar_width).min(rect.right()), baseline),
        );
        painter.rect_filled(bar, CornerRadius::same(1), color);
    }
    response
}

/// Линейный график RTT (живой монитор, последние ≤ 40 точек).
pub(crate) fn line_chart(
    ui: &mut Ui,
    values: &[f32],
    color: Color32,
    width: f32,
    height: f32,
    alt: &str,
) -> Response {
    let p = theme::palette(ui.ctx());
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, alt.to_owned()));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(6), p.bg_deep);
    painter.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    let inner = rect.shrink(6.0);
    if inner.width() <= 0.0 || inner.height() <= 0.0 {
        return response;
    }
    // Горизонтальная середина как ориентир.
    painter.line_segment(
        [
            Pos2::new(inner.left(), inner.center().y),
            Pos2::new(inner.right(), inner.center().y),
        ],
        Stroke::new(1.0, theme::tint(p.border, 0.6)),
    );
    let points = view_model::line_chart_points(values, inner.width(), inner.height());
    if points.is_empty() {
        return response;
    }
    let mapped: Vec<Pos2> = points
        .iter()
        .map(|&(x, y)| Pos2::new(inner.left() + x, inner.top() + y))
        .collect();
    if mapped.len() == 1 {
        painter.circle_filled(mapped[0], 3.0, color);
        return response;
    }
    for pair in mapped.windows(2) {
        painter.line_segment([pair[0], pair[1]], Stroke::new(2.0, color));
    }
    if let Some(last) = mapped.last() {
        painter.circle_filled(*last, 3.0, color);
    }
    response
}

/// Горизонтальные полосы Download / Upload (мини-визуализация скорости).
pub(crate) fn speed_bars(
    ui: &mut Ui,
    down_mbps: f64,
    up_mbps: Option<f64>,
    width: f32,
    alt: &str,
) -> Response {
    let p = theme::palette(ui.ctx());
    let height = 62.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, alt.to_owned()));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter_at(rect);
    let max = down_mbps
        .max(up_mbps.unwrap_or(0.0))
        .clamp(1.0, 1_000_000.0);
    let label_width = 78.0_f32.min((width * 0.35).max(0.0));
    let rows = [
        ("Download", down_mbps, p.accent),
        ("Upload", up_mbps.unwrap_or(0.0), p.indigo),
    ];
    for (row, (label, value, color)) in rows.iter().enumerate() {
        let y = rect.top() + 6.0 + row as f32 * 28.0;
        painter.text(
            Pos2::new(rect.left(), y + 7.0),
            Align2::LEFT_CENTER,
            *label,
            FontId::proportional(12.0),
            p.text_muted,
        );
        let track = Rect::from_min_size(
            Pos2::new(rect.left() + label_width, y),
            Vec2::new((width - label_width).max(4.0), 14.0),
        );
        painter.rect_filled(track, CornerRadius::same(7), p.bg_deep);
        painter.rect_stroke(
            track,
            CornerRadius::same(7),
            Stroke::new(1.0, p.border),
            StrokeKind::Inside,
        );
        let fraction = view_model::bar_fraction(*value, max);
        let fill_width = track.width() * fraction;
        if fill_width > 0.5 {
            let fill = Rect::from_min_size(track.min, Vec2::new(fill_width, track.height()));
            painter.rect_filled(fill, CornerRadius::same(7), *color);
        }
    }
    response
}

/// Шкала bufferbloat A–F с отметкой текущей оценки.
pub(crate) fn grade_scale(
    ui: &mut Ui,
    grade: Option<BufferbloatGrade>,
    width: f32,
    alt: &str,
) -> Response {
    let p = theme::palette(ui.ctx());
    let height = 34.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, alt.to_owned()));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter_at(rect);
    let letters = ["A", "B", "C", "D", "E", "F"];
    let colors = [p.green, p.green, p.yellow, p.yellow, p.red, p.red];
    let gap = 4.0;
    let cell_width = ((width - gap * 5.0) / 6.0).max(4.0);
    let active = grade.map(|g| match g {
        BufferbloatGrade::A => 0,
        BufferbloatGrade::B => 1,
        BufferbloatGrade::C => 2,
        BufferbloatGrade::D => 3,
        BufferbloatGrade::E => 4,
        BufferbloatGrade::F => 5,
    });
    for (index, (letter, color)) in letters.iter().zip(colors.iter()).enumerate() {
        let x = rect.left() + index as f32 * (cell_width + gap);
        let cell = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(cell_width, 22.0));
        let selected = active == Some(index);
        let fill = if selected {
            *color
        } else {
            theme::tint(*color, 0.18)
        };
        painter.rect_filled(cell, CornerRadius::same(5), fill);
        if selected {
            painter.rect_stroke(
                cell,
                CornerRadius::same(5),
                Stroke::new(2.0, p.text),
                StrokeKind::Inside,
            );
        }
        painter.text(
            cell.center(),
            Align2::CENTER_CENTER,
            *letter,
            FontId::proportional(13.0),
            if selected {
                p.accent_dark
            } else {
                p.text_muted
            },
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chart_geometry_accepts_empty_and_extreme_inputs() {
        // Чистые функции геометрии покрыты тестами view_model; здесь проверяем,
        // что константы/границы не приводят к делению на ноль.
        assert!(view_model::line_chart_points(&[], 100.0, 60.0).is_empty());
        assert!(!view_model::line_chart_points(&[1.0, 2.0], 100.0, 60.0).is_empty());
        assert!(view_model::sparkline_heights(&[], 20.0).is_empty());
        assert_eq!(view_model::bar_fraction(0.0, 0.0), 0.0);
    }
}
