//! Иконка и меню в системном трее Windows (`tray-icon` 0.29).
//!
//! Иконка генерируется программно (RGBA 32×32, цвет по статусу) через `image`.
//! Трей создаётся в потоке главного событийного цикла (eframe/winit), поэтому
//! скрытое окно `tray-icon` получает сообщения Windows через тот же цикл.
//! Пункты меню лишь выставляют атомарные флаги/шлют IPC-команды и вызывают
//! `request_repaint`, не трогая окно напрямую.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use image::{Rgba, RgbaImage};
use perehod_common::{MetricsSuite, Mode};
use tray_icon::menu::{Menu, MenuEvent, MenuEventHandler, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::ipc_client::{IpcCommand, IpcCommandSender};
use crate::view_model::StatusColor;

/// Размер иконки трея в пикселях.
pub const TRAY_ICON_SIZE: u32 = 32;
/// Подписи пунктов меню трея (в порядке отображения; используются в тестах).
pub const TRAY_MENU_LABELS: [&str; 9] = [
    "Открыть",
    "Пауза 30 мин",
    "Пауза 60 мин",
    "Снять паузу",
    "Проверить YouTube",
    "Проверить связь",
    "Остановить защиту",
    "Компактный вид",
    "Выход",
];

/// Флаги запросов от трея к приложению (потокобезопасно).
#[derive(Debug, Clone, Default)]
pub struct TraySignals {
    /// Пользователь выбрал «Открыть» или кликнул по иконке.
    pub open_requested: Arc<AtomicBool>,
    /// Пользователь выбрал «Выход».
    pub exit_requested: Arc<AtomicBool>,
    /// Пользователь выбрал «Компактный вид» (переключить компактный режим).
    pub compact_requested: Arc<AtomicBool>,
}

impl TraySignals {
    /// Создаёт новые флаги.
    pub fn new() -> Self {
        Self::default()
    }

    /// Атомарно забирает запрос «Открыть» (возвращает `true`, если он был).
    pub fn take_open(&self) -> bool {
        self.open_requested.swap(false, Ordering::SeqCst)
    }

    /// Атомарно забирает запрос «Выход» (возвращает `true`, если он был).
    pub fn take_exit(&self) -> bool {
        self.exit_requested.swap(false, Ordering::SeqCst)
    }

    /// Атомарно забирает запрос «Компактный вид».
    pub fn take_compact(&self) -> bool {
        self.compact_requested.swap(false, Ordering::SeqCst)
    }
}

/// Ошибка создания/обновления иконки трея.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayError {
    message: String,
}

impl TrayError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TrayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TrayError {}

/// Программно рисует круглую иконку статуса (RGBA, `size × size`).
///
/// Внешний тёмный контур, внутри — цвет статуса; углы прозрачные.
pub fn make_icon_rgba(color: StatusColor, size: u32) -> Vec<u8> {
    let size = size.max(8);
    let mut image = RgbaImage::new(size, size);
    let center = (size as f32 - 1.0) / 2.0;
    let outer = size as f32 * 0.48;
    let inner = size as f32 * 0.37;
    let [r, g, b] = color.rgb();
    let border = [24u8, 27, 32];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let distance = (dx * dx + dy * dy).sqrt();
            let pixel = if distance > outer {
                Rgba([0, 0, 0, 0])
            } else if distance > outer - 1.0 {
                let alpha = ((outer - distance).clamp(0.0, 1.0) * 255.0) as u8;
                Rgba([border[0], border[1], border[2], alpha])
            } else if distance > inner {
                Rgba([border[0], border[1], border[2], 255])
            } else {
                Rgba([r, g, b, 255])
            };
            image.put_pixel(x, y, pixel);
        }
    }
    image.into_raw()
}

/// Создаёт `tray_icon::Icon` для статуса.
pub fn make_tray_icon(color: StatusColor) -> Result<Icon, TrayError> {
    let rgba = make_icon_rgba(color, TRAY_ICON_SIZE);
    Icon::from_rgba(rgba, TRAY_ICON_SIZE, TRAY_ICON_SIZE)
        .map_err(|err| TrayError::new(format!("иконка трея: {err}")))
}

struct TrayMenuIds {
    open: MenuId,
    pause30: MenuId,
    pause60: MenuId,
    resume: MenuId,
    probe_youtube: MenuId,
    check_connection: MenuId,
    off: MenuId,
    compact: MenuId,
    exit: MenuId,
}

/// Живая иконка трея с меню; удаляется при `Drop`.
pub struct TrayHandle {
    icon: TrayIcon,
    _items: Vec<MenuItem>,
}

impl TrayHandle {
    /// Создаёт иконку трея с русским меню.
    ///
    /// Должно вызываться в главном потоке, где работает событийный цикл
    /// eframe/winit (иначе скрытое окно трея не будет получать сообщения).
    pub fn new(
        signals: TraySignals,
        commands: IpcCommandSender,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, TrayError> {
        let menu = Menu::new();
        let labels = TRAY_MENU_LABELS;
        let open = MenuItem::new(labels[0], true, None);
        let separator_one = PredefinedMenuItem::separator();
        let pause30 = MenuItem::new(labels[1], true, None);
        let pause60 = MenuItem::new(labels[2], true, None);
        let resume = MenuItem::new(labels[3], true, None);
        let separator_two = PredefinedMenuItem::separator();
        let probe_youtube = MenuItem::new(labels[4], true, None);
        let check_connection = MenuItem::new(labels[5], true, None);
        let separator_three = PredefinedMenuItem::separator();
        let off = MenuItem::new(labels[6], true, None);
        let compact = MenuItem::new(labels[7], true, None);
        let separator_four = PredefinedMenuItem::separator();
        let exit = MenuItem::new(labels[8], true, None);

        menu.append(&open)
            .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        menu.append(&separator_one)
            .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        for item in [&pause30, &pause60, &resume] {
            menu.append(item)
                .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        }
        menu.append(&separator_two)
            .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        for item in [&probe_youtube, &check_connection] {
            menu.append(item)
                .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        }
        menu.append(&separator_three)
            .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        for item in [&off, &compact] {
            menu.append(item)
                .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        }
        menu.append(&separator_four)
            .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;
        menu.append(&exit)
            .map_err(|err| TrayError::new(format!("меню трея: {err}")))?;

        let ids = Arc::new(TrayMenuIds {
            open: open.id().clone(),
            pause30: pause30.id().clone(),
            pause60: pause60.id().clone(),
            resume: resume.id().clone(),
            probe_youtube: probe_youtube.id().clone(),
            check_connection: check_connection.id().clone(),
            off: off.id().clone(),
            compact: compact.id().clone(),
            exit: exit.id().clone(),
        });

        let menu_signals = signals.clone();
        let menu_commands = commands.clone();
        let menu_repaint = repaint.clone();
        let handler: MenuEventHandler = Arc::new(move |event: MenuEvent| {
            let id = event.id();
            if *id == ids.open {
                menu_signals.open_requested.store(true, Ordering::SeqCst);
                (menu_repaint)();
            } else if *id == ids.pause30 {
                let _ = menu_commands.send(IpcCommand::Pause { minutes: 30 });
            } else if *id == ids.pause60 {
                let _ = menu_commands.send(IpcCommand::Pause { minutes: 60 });
            } else if *id == ids.resume {
                let _ = menu_commands.send(IpcCommand::Pause { minutes: 0 });
            } else if *id == ids.probe_youtube {
                let _ = menu_commands.send(IpcCommand::ProbeService {
                    id: "youtube".to_owned(),
                });
            } else if *id == ids.check_connection {
                let _ = menu_commands.send(IpcCommand::MetricsRun {
                    suite: MetricsSuite::Quick,
                    targets: None,
                    samples: None,
                });
            } else if *id == ids.off {
                let _ = menu_commands.send(IpcCommand::SetMode(Mode::Off));
            } else if *id == ids.compact {
                menu_signals.compact_requested.store(true, Ordering::SeqCst);
                (menu_repaint)();
            } else if *id == ids.exit {
                menu_signals.exit_requested.store(true, Ordering::SeqCst);
                (menu_repaint)();
            }
        });
        MenuEvent::set_event_handler(Some(handler));

        let click_signals = signals.clone();
        let click_repaint = repaint.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                click_signals.open_requested.store(true, Ordering::SeqCst);
                (click_repaint)();
            }
        }));

        let icon = TrayIconBuilder::new()
            .with_tooltip("Perehod — Переход")
            .with_icon(make_tray_icon(StatusColor::Gray)?)
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()
            .map_err(|err| TrayError::new(format!("иконка трея: {err}")))?;

        Ok(Self {
            icon,
            _items: vec![
                open,
                pause30,
                pause60,
                resume,
                probe_youtube,
                check_connection,
                off,
                compact,
                exit,
            ],
        })
    }

    /// Обновляет цвет иконки и всплывающую подсказку.
    pub fn set_status(&self, color: StatusColor, tooltip: &str) -> Result<(), TrayError> {
        self.icon
            .set_icon(Some(make_tray_icon(color)?))
            .map_err(|err| TrayError::new(format!("обновление иконки трея: {err}")))?;
        self.icon
            .set_tooltip(Some(tooltip))
            .map_err(|err| TrayError::new(format!("подсказка трея: {err}")))?;
        Ok(())
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        MenuEvent::set_event_handler(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel_at(rgba: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let offset = ((y * size + x) * 4) as usize;
        [
            rgba[offset],
            rgba[offset + 1],
            rgba[offset + 2],
            rgba[offset + 3],
        ]
    }

    #[test]
    fn icon_rgba_has_expected_size_and_transparent_corners() {
        let rgba = make_icon_rgba(StatusColor::Green, TRAY_ICON_SIZE);
        assert_eq!(rgba.len(), (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize);
        assert_eq!(pixel_at(&rgba, TRAY_ICON_SIZE, 0, 0), [0, 0, 0, 0]);
        assert_eq!(pixel_at(&rgba, TRAY_ICON_SIZE, 31, 31), [0, 0, 0, 0]);
        assert_eq!(pixel_at(&rgba, TRAY_ICON_SIZE, 0, 31)[3], 0);
    }

    #[test]
    fn icon_center_uses_status_color() {
        for color in [
            StatusColor::Green,
            StatusColor::Yellow,
            StatusColor::Gray,
            StatusColor::Red,
        ] {
            let rgba = make_icon_rgba(color, TRAY_ICON_SIZE);
            let center = pixel_at(&rgba, TRAY_ICON_SIZE, 16, 16);
            assert_eq!(&center[..3], &color.rgb());
            assert_eq!(center[3], 255);
            // Кольцо-контур темнее и не прозрачное.
            let ring = pixel_at(&rgba, TRAY_ICON_SIZE, 16, 2);
            assert_eq!(ring[3], 255);
            assert!(ring[0] < 100);
        }
    }

    #[test]
    fn icons_differ_by_status_color() {
        let green = make_icon_rgba(StatusColor::Green, TRAY_ICON_SIZE);
        let red = make_icon_rgba(StatusColor::Red, TRAY_ICON_SIZE);
        assert_ne!(green, red);
        let small = make_icon_rgba(StatusColor::Gray, 4);
        let expected = 8u32 * 8 * 4;
        assert_eq!(small.len(), expected as usize);
    }

    #[test]
    fn signals_take_resets_flag() {
        let signals = TraySignals::new();
        assert!(!signals.take_open());
        assert!(!signals.take_exit());
        assert!(!signals.take_compact());
        signals.open_requested.store(true, Ordering::SeqCst);
        signals.exit_requested.store(true, Ordering::SeqCst);
        signals.compact_requested.store(true, Ordering::SeqCst);
        assert!(signals.take_open());
        assert!(!signals.take_open());
        assert!(signals.take_exit());
        assert!(!signals.take_exit());
        assert!(signals.take_compact());
        assert!(!signals.take_compact());
    }

    #[test]
    fn tray_menu_has_required_quick_actions() {
        for label in [
            "Открыть",
            "Пауза 30 мин",
            "Пауза 60 мин",
            "Снять паузу",
            "Проверить YouTube",
            "Проверить связь",
            "Остановить защиту",
            "Компактный вид",
            "Выход",
        ] {
            assert!(TRAY_MENU_LABELS.contains(&label), "нет пункта {label}");
        }
    }
}
