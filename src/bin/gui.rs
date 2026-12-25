#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Desktop window. Every edit is applied to the engine and saved at once.
use eframe::egui::{self, Color32, RichText, ScrollArea, TextEdit, Ui};
use hproxee::config::*;
use hproxee::engine::{Engine, Level, Mode};
use hproxee::{STORE, autostart, process, rules::file_name};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const RED: Color32 = Color32::from_rgb(225, 90, 80);
const GREEN: Color32 = Color32::from_rgb(70, 175, 95);
const MAC: bool = cfg!(target_os = "macos");
const APPS_HINT: &str = if MAC {
    "Any - e.g. curl; /Applications/Slack.app/*"
} else {
    "Any - e.g. chrome.exe; C:\\Games\\*"
};

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Connections,
    Proxies,
    Chains,
    Rules,
    Settings,
    Log,
    About,
}

/// Item being edited; the index is None for a new one.
enum Editor {
    Proxy(Option<usize>, ProxyServer),
    Chain(Option<usize>, Chain),
    Rule(Option<usize>, Rule),
}

/// What was chosen in the tray menu, for the next [`App::logic`] call.
#[derive(Default)]
struct TrayRequests {
    toggle: AtomicBool,
    quit: AtomicBool,
}

struct Tray {
    icon: TrayIcon,
    toggle: MenuItem,
    /// Running state shown now.
    shown: Option<bool>,
}

fn show_window(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
}

/// A click on the Dock icon brings back a minimized window, but not a hidden one.
fn hide_window(ctx: &egui::Context) {
    ctx.send_viewport_cmd(if MAC {
        egui::ViewportCommand::Minimized(true)
    } else {
        egui::ViewportCommand::Visible(false)
    });
}

/// What to write in a rule for a program that the user picks.
fn pick_program() -> Option<String> {
    if MAC {
        // An app is a folder, and often a helper inside it makes the connections.
        let f = rfd::FileDialog::new().set_directory("/Applications").pick_file()?;
        let f = f.to_string_lossy();
        return Some(if f.ends_with(".app") { format!("{f}/*") } else { f.into_owned() });
    }
    let f = rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()?;
    Some(f.file_name()?.to_string_lossy().into_owned())
}

impl Tray {
    fn new(ctx: &egui::Context, requests: &Arc<TrayRequests>) -> anyhow::Result<Self> {
        let open = MenuItem::new("Open hproxee", true, None);
        let toggle = MenuItem::new("Start", true, None);
        let exit = MenuItem::new("Exit", true, None);
        let menu = Menu::with_items(&[&open, &toggle, &exit])?;
        // Before the icon exists: an event that arrives first would shut out the handler for good.
        let c = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left, button_state: MouseButtonState::Up, ..
            } = e
                && !MAC
            {
                show_window(&c);
            }
        }));
        let i = icon();
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(MAC)
            .with_icon(tray_icon::Icon::from_rgba(i.rgba, i.width, i.height)?)
            .build()?;
        let (c, r) = (ctx.clone(), requests.clone());
        let (open, toggle_id, exit) = (open.id().clone(), toggle.id().clone(), exit.id().clone());
        MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
            if e.id == open {
                show_window(&c);
            } else if e.id == toggle_id {
                r.toggle.store(true, Relaxed);
            } else if e.id == exit {
                r.quit.store(true, Relaxed);
                c.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            c.request_repaint();
        })));
        Ok(Self { icon: tray, toggle, shown: None })
    }

    fn show_state(&mut self, running: bool) {
        if self.shown != Some(running) {
            self.shown = Some(running);
            self.toggle.set_text(if running { "Stop" } else { "Start" });
            let text = if running { "hproxee: running" } else { "hproxee: stopped" };
            let _ = self.icon.set_tooltip(Some(text));
        }
    }
}

type CheckResult = Arc<Mutex<Option<(bool, String)>>>;

struct App {
    engine: Arc<Engine>,
    /// macOS asks for the password meanwhile, which must not freeze the window.
    starting: Option<JoinHandle<anyhow::Result<()>>>,
    profile: Profile,
    path: PathBuf,
    tab: Tab,
    editor: Option<Editor>,
    error: Option<String>,
    settings: Settings,
    check_target: String,
    check: Option<(String, CheckResult)>,
    active_only: bool,
    speed: (Instant, u64, u64, f64, f64),
    logo: egui::TextureHandle,
    requests: Arc<TrayRequests>,
    /// Start hidden; cleared once done.
    hide: bool,
    /// Whether hproxee starts with the system; read when the settings are first shown.
    autostart: Option<bool>,
    /// None when Windows has no taskbar; closing the window then ends the program.
    tray: Option<Tray>,
}

fn bytes(n: f64) -> String {
    let (mut n, mut unit) = (n, "B");
    for u in ["KB", "MB", "GB", "TB"] {
        if n < 1024.0 {
            break;
        }
        (n, unit) = (n / 1024.0, u);
    }
    if unit == "B" { format!("{n:.0} B") } else { format!("{n:.1} {unit}") }
}

fn last_profile_file() -> PathBuf {
    data_dir().join("last.txt")
}

impl App {
    fn new(ctx: &egui::Context, autostart: bool) -> anyhow::Result<Self> {
        let path = std::fs::read_to_string(last_profile_file())
            .map(|s| PathBuf::from(s.trim()))
            .ok()
            .filter(|p| p.is_file())
            .unwrap_or_else(default_profile_path);
        let mut error = None;
        // Never save over a file that could not be read.
        let mut path = path;
        let profile = if path.exists() {
            Profile::load(&path).unwrap_or_else(|e| {
                error = Some(format!("{e:#}"));
                path = data_dir().join("recovered.json");
                Profile::default()
            })
        } else {
            Profile::default()
        };
        let engine = match Engine::new(profile.clone()) {
            Ok(e) => e,
            Err(e) => {
                error = Some(format!("{e:#}"));
                path = data_dir().join("recovered.json");
                Engine::new(Profile::default())?
            }
        };
        let profile = engine.shared.compiled().profile.clone();
        let requests = Arc::new(TrayRequests::default());
        requests.toggle.store(autostart, Relaxed);
        let tray = Tray::new(ctx, &requests).ok();
        Ok(Self {
            requests,
            hide: autostart && tray.is_some(),
            autostart: None,
            tray,
            engine: Arc::new(engine),
            starting: None,
            settings: profile.settings.clone(),
            profile,
            path,
            tab: Tab::Connections,
            editor: None,
            error,
            check_target: "www.google.com:80".into(),
            check: None,
            active_only: false,
            speed: (Instant::now(), 0, 0, 0.0, 0.0),
            logo: load_logo(ctx),
        })
    }

    /// Apply and save an edited profile. On error nothing changes.
    fn commit(&mut self, p: Profile) -> bool {
        let r = self.engine.set_profile(p.clone()).and_then(|()| p.save(&self.path));
        match r {
            Ok(()) => {
                self.settings = p.settings.clone();
                self.profile = p;
                true
            }
            Err(e) => {
                let _ = self.engine.set_profile(self.profile.clone());
                self.error = Some(format!("{e:#}"));
                false
            }
        }
    }

    fn switch_to(&mut self, path: PathBuf, p: Profile) {
        let old = std::mem::replace(&mut self.path, path);
        if self.commit(p) {
            let _ = std::fs::create_dir_all(data_dir());
            let _ = std::fs::write(last_profile_file(), self.path.to_string_lossy().as_bytes());
        } else {
            self.path = old;
        }
    }

    fn start(&mut self, mode: Mode) {
        if MAC && mode == Mode::Transparent {
            let engine = self.engine.clone();
            self.starting = Some(std::thread::spawn(move || engine.start(mode)));
        } else {
            let result = self.engine.start(mode);
            self.started(result);
        }
    }

    fn started(&mut self, result: anyhow::Result<()>) {
        if let Err(e) = result {
            self.error = Some(format!("Cannot start: {e:#}"));
        }
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            if self.starting.is_some() {
                ui.add_enabled(false, egui::Button::new("Starting..."));
            } else if self.engine.is_running() {
                if ui.button("Stop").clicked() {
                    self.engine.stop();
                }
            } else if STORE {
                if ui.button("Start").clicked() {
                    self.start(Mode::ListenerOnly);
                }
            } else if !MAC && process::is_elevated() {
                if ui.button("Start").clicked() {
                    self.start(Mode::Transparent);
                }
            } else {
                #[cfg(windows)]
                let b = ui.button("Start as administrator");
                #[cfg(windows)]
                if b.on_hover_text("Redirecting other programs needs administrator rights").clicked()
                    && process::relaunch_elevated()
                {
                    self.requests.quit.store(true, Relaxed);
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
                #[cfg(target_os = "macos")]
                if ui.button("Start").on_hover_text("macOS will ask for your password").clicked() {
                    self.start(Mode::Transparent);
                }
                let b = ui.button("Listener only");
                if b.on_hover_text("Only open the local SOCKS/HTTP proxy").clicked() {
                    self.start(Mode::ListenerOnly);
                }
            }
            ui.separator();
            ui.menu_button("Profile", |ui| {
                let dialog = || rfd::FileDialog::new().add_filter("hproxee profile", &["json"]);
                if ui.button("New...").clicked() {
                    if let Some(f) = dialog().set_file_name("profile.json").save_file() {
                        self.switch_to(f, Profile::default());
                    }
                    ui.close();
                }
                if ui.button("Open...").clicked() {
                    if let Some(f) = dialog().pick_file() {
                        match Profile::load(&f) {
                            Ok(p) => self.switch_to(f, p),
                            Err(e) => self.error = Some(format!("{e:#}")),
                        }
                    }
                    ui.close();
                }
                if ui.button("Save as...").clicked() {
                    if let Some(f) = dialog().set_file_name("profile.json").save_file() {
                        self.switch_to(f, self.profile.clone());
                    }
                    ui.close();
                }
            });
            ui.separator();
            for (t, name) in [
                (Tab::Connections, "Connections"),
                (Tab::Proxies, "Proxies"),
                (Tab::Chains, "Chains"),
                (Tab::Rules, "Rules"),
                (Tab::Settings, "Settings"),
                (Tab::Log, "Log"),
                (Tab::About, "About"),
            ] {
                ui.selectable_value(&mut self.tab, t, name);
            }
        });
    }

    fn status_bar(&mut self, ui: &mut Ui) {
        let sh = &self.engine.shared;
        let (up, down) = (sh.total_up.load(Relaxed), sh.total_down.load(Relaxed));
        let dt = self.speed.0.elapsed().as_secs_f64();
        if dt >= 1.0 {
            let rate = |now: u64, old: u64| (now - old) as f64 / dt;
            self.speed =
                (Instant::now(), up, down, rate(up, self.speed.1), rate(down, self.speed.2));
        }
        ui.horizontal(|ui| {
            let (text, color) = match (self.engine.is_running(), self.engine.is_transparent()) {
                (true, true) => ("● Redirecting all programs", GREEN),
                (true, false) => ("● Local listener only", GREEN),
                _ => ("● Stopped", RED),
            };
            ui.colored_label(color, text);
            ui.separator();
            ui.label(format!("Up {} ({}/s)", bytes(up as f64), bytes(self.speed.3)));
            ui.label(format!("Down {} ({}/s)", bytes(down as f64), bytes(self.speed.4)));
            ui.separator();
            ui.label(self.path.display().to_string());
        });
    }

    fn connections(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.active_only, "Active only");
            if !STORE {
                ui.weak(if MAC {
                    "Direct connections appear here too: macOS sends every connection through hproxee."
                } else {
                    "Direct connections go out untouched and appear only in the log."
                });
            }
        });
        if STORE {
            ui.horizontal_wrapped(|ui| {
                let port = self.profile.settings.local_port;
                ui.label(format!(
                    "Programs that use the proxy 127.0.0.1:{port} (HTTP or SOCKS) follow your rules."
                ));
                if ui.button("Windows proxy settings...").clicked() {
                    process::open_link("ms-settings:network-proxy");
                }
                ui.weak("Turn the Windows proxy off again before you stop or close hproxee.");
            });
        }
        let list: Vec<_> = self.engine.shared.connections();
        let list: Vec<_> =
            list.into_iter().filter(|c| !self.active_only || c.is_active()).collect();
        ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("conns").striped(true).num_columns(9).show(ui, |ui| {
                for h in ["", "Program", "Target", "Rule", "Via", "Sent", "Received", "Time", "Status"] {
                    ui.strong(h);
                }
                ui.end_row();
                for c in list {
                    let active = c.is_active();
                    if ui.add_enabled(active, egui::Button::new("×").small()).clicked() {
                        c.close();
                    }
                    ui.label(format!("{} ({})", file_name(&c.app), c.pid)).on_hover_text(&c.app);
                    ui.label(&c.target);
                    ui.label(&c.rule);
                    ui.label(c.via.lock().unwrap().as_str());
                    ui.label(bytes(c.up.load(Relaxed) as f64));
                    ui.label(bytes(c.down.load(Relaxed) as f64));
                    let end = c.ended.lock().unwrap().unwrap_or_else(Instant::now);
                    let s = (end - c.started).as_secs();
                    ui.label(format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60));
                    let status = c.status.lock().unwrap().clone();
                    match status.as_str() {
                        "Active" => ui.colored_label(GREEN, status),
                        "Closed" | "Connecting" => ui.weak(status),
                        _ => ui.colored_label(RED, status),
                    };
                    ui.end_row();
                }
            });
        });
    }

    fn proxies(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("+ Add proxy").clicked() {
                self.editor = Some(Editor::Proxy(None, ProxyServer::default()));
            }
            ui.separator();
            ui.label("Check target");
            ui.add(TextEdit::singleline(&mut self.check_target).desired_width(200.0));
        });
        ui.separator();
        let mut remove = None;
        egui::Grid::new("proxies").striped(true).num_columns(5).show(ui, |ui| {
            for h in ["Name", "Address", "Protocol", "Login", ""] {
                ui.strong(h);
            }
            ui.end_row();
            for (n, p) in self.profile.proxies.iter().enumerate() {
                ui.label(&p.name);
                ui.label(format!("{}:{}", p.host, p.port));
                ui.label(p.protocol.label());
                ui.label(if p.username.is_empty() { "-" } else { &p.username });
                ui.horizontal(|ui| {
                    if ui.button("Edit").clicked() {
                        self.editor = Some(Editor::Proxy(Some(n), p.clone()));
                    }
                    if ui.button("Check").clicked() {
                        let r = self.engine.check_proxy_async(p.clone(), self.check_target.clone());
                        self.check = Some((p.name.clone(), r));
                    }
                    let free = !self.profile.proxy_in_use(&p.name);
                    let b = ui.add_enabled(free, egui::Button::new("Delete"));
                    if b.on_disabled_hover_text("Used by a rule or chain").clicked() {
                        remove = Some(n);
                    }
                });
                ui.end_row();
            }
        });
        if let Some(n) = remove {
            let mut p = self.profile.clone();
            p.proxies.remove(n);
            self.commit(p);
        }
        if let Some((name, r)) = &self.check {
            ui.separator();
            ui.strong(format!("Proxy check: {name}"));
            match &*r.lock().unwrap() {
                Some((ok, text)) => {
                    ui.colored_label(if *ok { GREEN } else { RED }, text);
                }
                None => {
                    ui.spinner();
                }
            }
        }
    }

    fn chains(&mut self, ui: &mut Ui) {
        if ui.button("+ Add chain").clicked() {
            self.editor = Some(Editor::Chain(None, Chain::default()));
        }
        ui.separator();
        let mut remove = None;
        egui::Grid::new("chains").striped(true).num_columns(4).show(ui, |ui| {
            for h in ["Name", "Type", "Proxies", ""] {
                ui.strong(h);
            }
            ui.end_row();
            for (n, c) in self.profile.chains.iter().enumerate() {
                ui.label(&c.name);
                ui.label(c.kind.label());
                let sep = if c.kind == ChainKind::Simple { " > " } else { ", " };
                ui.label(c.proxies.join(sep));
                ui.horizontal(|ui| {
                    if ui.button("Edit").clicked() {
                        self.editor = Some(Editor::Chain(Some(n), c.clone()));
                    }
                    let free = !self.profile.chain_in_use(&c.name);
                    let b = ui.add_enabled(free, egui::Button::new("Delete"));
                    if b.on_disabled_hover_text("Used by a rule").clicked() {
                        remove = Some(n);
                    }
                });
                ui.end_row();
            }
        });
        if let Some(n) = remove {
            let mut p = self.profile.clone();
            p.chains.remove(n);
            self.commit(p);
        }
    }

    fn rules(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("+ Add rule").clicked() {
                self.editor = Some(Editor::Rule(None, Rule::default()));
            }
            ui.weak("Checked from top to bottom; the first match wins.");
        });
        ui.separator();
        let mut p = self.profile.clone();
        let count = p.rules.len();
        let (mut swap, mut remove) = (None, None);
        ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("rules").striped(true).num_columns(7).show(ui, |ui| {
                for h in ["On", "Name", "Applications", "Target hosts", "Ports", "Action", ""] {
                    ui.strong(h);
                }
                ui.end_row();
                let any = |ui: &mut Ui, s: &str| {
                    let short: String = s.chars().take(40).collect();
                    let dots = if short.len() < s.len() { "..." } else { "" };
                    let text = if s.is_empty() { "Any".into() } else { short + dots };
                    ui.label(text).on_hover_text(s);
                };
                for (n, r) in p.rules.iter_mut().enumerate() {
                    ui.checkbox(&mut r.enabled, "");
                    ui.label(&r.name);
                    any(ui, &r.applications);
                    any(ui, &r.hosts);
                    any(ui, &r.ports);
                    ui.label(r.action.label());
                    ui.horizontal(|ui| {
                        if ui.add_enabled(n > 0, egui::Button::new("Up")).clicked() {
                            swap = Some((n, n - 1));
                        }
                        if ui.add_enabled(n + 1 < count, egui::Button::new("Down")).clicked() {
                            swap = Some((n, n + 1));
                        }
                        if ui.button("Edit").clicked() {
                            self.editor = Some(Editor::Rule(Some(n), r.clone()));
                        }
                        if ui.button("Delete").clicked() {
                            remove = Some(n);
                        }
                    });
                    ui.end_row();
                }
                ui.label("");
                ui.strong("Default");
                for _ in 0..3 {
                    ui.label("Any");
                }
                action_combo(ui, "default_action", &mut p.default_action, &self.profile);
                ui.end_row();
            });
        });
        if let Some((a, b)) = swap {
            p.rules.swap(a, b);
        }
        if let Some(n) = remove {
            p.rules.remove(n);
        }
        if p != self.profile {
            self.commit(p);
        }
    }

    /// Kept by the system and not in the profile, so it applies at once.
    fn startup_settings(&mut self, ui: &mut Ui) {
        let mut on = *self.autostart.get_or_insert_with(autostart::is_on);
        let (allowed, installed) = (MAC || process::is_elevated(), autostart::is_installed());
        ui.heading("Startup");
        let text = if MAC { "Start at login and redirect at once" } else { "Start with Windows and redirect at once" };
        if ui.add_enabled(allowed && installed, egui::Checkbox::new(&mut on, text)).changed() {
            if let Err(e) = autostart::set(on) {
                self.error = Some(format!("{e:#}"));
            }
            self.autostart = None;
        }
        ui.weak(if MAC {
            if installed {
                "Opens in the menu bar when you sign in. macOS asks for your password each time."
            } else {
                "Move hproxee to the Applications folder first."
            }
        } else if !installed {
            "Only for a copy set up with the installer."
        } else if !allowed {
            "To change this, press \"Start as administrator\" first."
        } else {
            "Starts next to the clock when you sign in, without asking for administrator rights."
        });
        ui.separator();
    }

    fn settings(&mut self, ui: &mut Ui) {
        if !STORE {
            self.startup_settings(ui);
        }
        let s = &mut self.settings;
        if !STORE {
            interception_settings(ui, s);
        }
        ui.heading("Connections");
        ui.horizontal(|ui| {
            ui.label("Connection timeout (seconds)");
            ui.add(egui::DragValue::new(&mut s.connect_timeout_secs).range(1..=300));
        });
        ui.separator();
        ui.heading("Local proxy");
        ui.horizontal(|ui| {
            if STORE {
                ui.label("Accept SOCKS4/5 and HTTP on 127.0.0.1 port");
            } else {
                ui.checkbox(
                    &mut s.local_listener,
                    "Also accept SOCKS4/5 and HTTP on 127.0.0.1 port",
                );
            }
            ui.add(egui::DragValue::new(&mut s.local_port).range(1..=65535));
        });
        ui.weak("Uses the same rules. Takes effect at the next start.");
        ui.separator();
        ui.heading("Window");
        ui.checkbox(&mut s.close_to_tray, if MAC {
            "Keep running in the menu bar when the window is closed"
        } else {
            "Keep running next to the clock when the window is closed"
        });
        ui.weak(if MAC {
            "To end the program, click its icon there and choose Exit."
        } else {
            "To end the program, right-click its icon there and choose Exit."
        });
        ui.separator();
        ui.heading("Log");
        ui.checkbox(&mut s.verbose, "Verbose");
        ui.checkbox(&mut s.log_to_file, "Write to file");
        ui.weak(data_dir().join("logs").display().to_string());
        ui.separator();
        let changed = *s != self.profile.settings;
        ui.horizontal(|ui| {
            if ui.add_enabled(changed, egui::Button::new("Apply")).clicked() {
                let p = Profile { settings: self.settings.clone(), ..self.profile.clone() };
                self.commit(p);
            }
            if ui.add_enabled(changed, egui::Button::new("Discard")).clicked() {
                self.settings = self.profile.settings.clone();
            }
        });
    }

    fn log(&mut self, ui: &mut Ui) {
        let lines = self.engine.shared.log_lines();
        ui.horizontal(|ui| {
            if ui.button("Clear").clicked() {
                self.engine.shared.clear_log();
            }
            if ui.button("Copy").clicked() {
                let text: Vec<_> =
                    lines.iter().map(|l| format!("{} {:?} {}", l.time, l.level, l.text)).collect();
                ui.ctx().copy_text(text.join("\r\n"));
            }
        });
        ui.separator();
        let h = ui.text_style_height(&egui::TextStyle::Monospace);
        ScrollArea::both().auto_shrink(false).stick_to_bottom(true).show_rows(
            ui,
            h,
            lines.len(),
            |ui, range| {
                for l in &lines[range] {
                    let t = RichText::new(format!("{}  {}", &l.time[11..], l.text)).monospace();
                    let t = match l.level {
                        Level::Error => t.color(RED),
                        Level::Debug => t.weak(),
                        Level::Info => t,
                    };
                    ui.add(egui::Label::new(t).extend());
                }
            },
        );
    }

    fn editor(&mut self, ctx: &egui::Context) {
        let Some(mut ed) = self.editor.take() else { return };
        let (mut save, mut cancel) = (false, false);
        egui::Modal::new(egui::Id::unique("editor")).show(ctx, |ui| {
            ui.set_width(480.0);
            let field = |ui: &mut Ui, label: &str, v: &mut String, hint: &str| {
                ui.label(label);
                ui.add(TextEdit::singleline(v).hint_text(hint).desired_width(340.0));
                ui.end_row();
            };
            egui::Grid::new("fields").num_columns(2).show(ui, |ui| match &mut ed {
                Editor::Proxy(_, p) => {
                    field(ui, "Name", &mut p.name, "");
                    field(ui, "Address", &mut p.host, "host name or IP");
                    ui.label("Port");
                    ui.add(egui::DragValue::new(&mut p.port).range(1..=65535));
                    ui.end_row();
                    ui.label("Protocol");
                    egui::ComboBox::from_id_salt("protocol")
                        .selected_text(p.protocol.label())
                        .show_ui(ui, |ui| {
                            for x in Protocol::ALL {
                                ui.selectable_value(&mut p.protocol, x, x.label());
                            }
                        });
                    ui.end_row();
                    field(ui, "User name", &mut p.username, "empty: no login");
                    ui.label("Password");
                    let e = TextEdit::singleline(&mut p.password).password(true);
                    ui.add(e.desired_width(340.0));
                    ui.end_row();
                }
                Editor::Chain(_, c) => {
                    field(ui, "Name", &mut c.name, "");
                    ui.label("Type");
                    ui.horizontal(|ui| {
                        for x in ChainKind::ALL {
                            ui.selectable_value(&mut c.kind, x, x.label());
                        }
                    });
                    ui.end_row();
                    ui.label("Proxies");
                    ui.vertical(|ui| {
                        let (mut up, mut del) = (None, None);
                        for (n, name) in c.proxies.iter().enumerate() {
                            ui.horizontal(|ui| {
                                if ui.add_enabled(n > 0, egui::Button::new("Up")).clicked() {
                                    up = Some(n);
                                }
                                if ui.button("×").clicked() {
                                    del = Some(n);
                                }
                                ui.label(format!("{}. {name}", n + 1));
                            });
                        }
                        if let Some(n) = up {
                            c.proxies.swap(n, n - 1);
                        }
                        if let Some(n) = del {
                            c.proxies.remove(n);
                        }
                        ui.menu_button("+ Add", |ui| {
                            for p in &self.profile.proxies {
                                if !c.proxies.contains(&p.name) && ui.button(&p.name).clicked() {
                                    c.proxies.push(p.name.clone());
                                    ui.close();
                                }
                            }
                        });
                    });
                    ui.end_row();
                    ui.label("");
                    match c.kind {
                        ChainKind::Simple => ui.weak("Traffic passes through every proxy, in order."),
                        ChainKind::Redundancy => {
                            ui.checkbox(&mut c.fallback_direct, "Connect directly if all proxies fail")
                        }
                        ChainKind::LoadBalancing => {
                            ui.checkbox(&mut c.sticky_per_app, "Same proxy for the same program")
                        }
                    };
                    ui.end_row();
                }
                Editor::Rule(_, r) => {
                    field(ui, "Name", &mut r.name, "");
                    field(ui, "Applications", &mut r.applications, APPS_HINT);
                    ui.label("");
                    if ui.button("Browse...").clicked()
                        && let Some(f) = pick_program()
                    {
                        if !r.applications.trim().is_empty() {
                            r.applications += "; ";
                        }
                        r.applications += &f;
                    }
                    ui.end_row();
                    field(ui, "Target hosts", &mut r.hosts, "Any - e.g. *.site.com; 10.0.0.0/8; 1.1.1.1-1.1.1.9");
                    field(ui, "Target ports", &mut r.ports, "Any - e.g. 80; 443; 8000-9000");
                    ui.label("Action");
                    action_combo(ui, "rule_action", &mut r.action, &self.profile);
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut r.enabled, "Enabled");
                    ui.end_row();
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                save = ui.button("Save").clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        if cancel || (save && self.save_editor(&ed)) {
            return;
        }
        self.editor = Some(ed);
    }

    fn save_editor(&mut self, ed: &Editor) -> bool {
        let mut p = self.profile.clone();
        let r = match ed {
            Editor::Proxy(at, v) => {
                let mut v = v.clone();
                (v.name, v.host) = (v.name.trim().into(), v.host.trim().into());
                if v.host.is_empty() {
                    Err("Enter the proxy address".into())
                } else {
                    let old = at.map(|n| p.proxies[n].name.clone());
                    put(&mut p.proxies, *at, v.clone(), |x| &x.name).map(|()| {
                        if let Some(old) = old {
                            p.rename_proxy(&old, &v.name);
                        }
                    })
                }
            }
            Editor::Chain(at, v) => {
                let v = Chain { name: v.name.trim().into(), ..v.clone() };
                if v.proxies.is_empty() {
                    Err("Add at least one proxy".into())
                } else {
                    let old = at.map(|n| p.chains[n].name.clone());
                    put(&mut p.chains, *at, v.clone(), |x| &x.name).map(|()| {
                        if let Some(old) = old {
                            p.rename_chain(&old, &v.name);
                        }
                    })
                }
            }
            Editor::Rule(at, v) => {
                put(&mut p.rules, *at, Rule { name: v.name.trim().into(), ..v.clone() }, |x| &x.name)
            }
        };
        match r {
            Ok(()) => self.commit(p),
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }
}

/// Insert or replace an item, keeping names present and unique.
fn put<T>(v: &mut Vec<T>, at: Option<usize>, x: T, name: fn(&T) -> &String) -> Result<(), String> {
    if name(&x).is_empty() {
        return Err("Enter a name".into());
    }
    if v.iter().enumerate().any(|(n, y)| Some(n) != at && name(y) == name(&x)) {
        return Err(format!("The name '{}' is already used", name(&x)));
    }
    match at {
        Some(n) => v[n] = x,
        None => v.push(x),
    }
    Ok(())
}

fn load_logo(ctx: &egui::Context) -> egui::TextureHandle {
    let i = icon();
    let size = [i.width as usize, i.height as usize];
    let image = egui::ColorImage::from_rgba_unmultiplied(size, &i.rgba);
    ctx.load_texture("logo", image, egui::TextureOptions::LINEAR)
}

fn about(ui: &mut Ui, logo: &egui::TextureHandle) {
    let link = |ui: &mut Ui, text: &str, url: &str| {
        if ui.link(text).on_hover_text(url).clicked() {
            process::open_link(url);
        }
    };
    ui.add_space(16.0);
    ui.horizontal(|ui| {
        ui.image((logo.id(), egui::vec2(72.0, 72.0)));
        ui.vertical(|ui| {
            ui.heading("hproxee");
            let edition = if STORE { " (Microsoft Store edition)" } else { "" };
            ui.label(format!("Version {}{edition}", env!("CARGO_PKG_VERSION")));
            ui.weak(env!("CARGO_PKG_DESCRIPTION"));
        });
    });
    ui.add_space(12.0);
    egui::Grid::new("about").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
        ui.strong("Authors");
        ui.label("Huỳnh Hải Huỳnh and Claude");
        ui.end_row();
        ui.strong("Email");
        ui.horizontal(|ui| {
            let email = "huynhhaihuynh@gmail.com";
            ui.label(email);
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(email.into());
            }
        });
        ui.end_row();
        ui.strong("GitHub");
        link(ui, env!("CARGO_PKG_REPOSITORY"), env!("CARGO_PKG_REPOSITORY"));
        ui.end_row();
        if !STORE && !MAC {
            ui.strong("Uses");
            let text = "WinDivert 2.2.2 by basil00 (LGPLv3 or GPLv2)";
            link(ui, text, "https://github.com/basil00/WinDivert");
            ui.end_row();
        }
    });
}

fn interception_settings(ui: &mut Ui, s: &mut Settings) {
    ui.heading("Redirecting programs");
    ui.checkbox(&mut s.dns_via_proxy, "Resolve host names through the proxy");
    ui.weak(
        "Programs get placeholder addresses (198.18.x.x) and the proxy resolves the real name.\n\
         UDP programs that look up names (games, calls) will not work in this mode.",
    );
    ui.horizontal(|ui| {
        ui.label("Always use system DNS for");
        ui.add(TextEdit::singleline(&mut s.dns_exclude).desired_width(400.0));
    });
    ui.checkbox(&mut s.block_quic, if MAC {
        "Block QUIC (UDP 443)"
    } else {
        "Block QUIC (UDP 443) for proxied traffic"
    });
    ui.weak("Only TCP can be proxied. Blocking QUIC makes browsers use TCP instead of going around the proxy.");
    ui.checkbox(&mut s.refuse_ipv6, if MAC {
        "Use only IPv4"
    } else {
        "Use only IPv4 for proxied traffic"
    });
    ui.weak("Turn off only if your proxy can reach IPv6 addresses. Most SSH tunnels cannot.");
    if MAC {
        ui.weak(
            "On macOS both options apply to every program while redirecting, \
             unless all rules are Direct.",
        );
    }
    ui.separator();
}

fn action_combo(ui: &mut Ui, id: &str, a: &mut Action, p: &Profile) {
    egui::ComboBox::from_id_salt(id).width(200.0).selected_text(a.label()).show_ui(ui, |ui| {
        let proxies = p.proxies.iter().map(|x| Action::Proxy(x.name.clone()));
        let chains = p.chains.iter().map(|x| Action::Chain(x.name.clone()));
        for x in [Action::Direct, Action::Block].into_iter().chain(proxies).chain(chains) {
            let label = x.label();
            ui.selectable_value(a, x, label);
        }
    });
}

impl App {
    /// Start in the best mode this copy can use, or show the window when it cannot start.
    fn toggle(&mut self, ctx: &egui::Context) {
        if self.starting.is_some() {
            return;
        }
        if self.engine.is_running() {
            self.engine.stop();
        } else if STORE {
            self.start(Mode::ListenerOnly);
        } else if MAC || process::is_elevated() {
            self.start(Mode::Transparent);
        } else {
            self.error = Some("Press \"Start as administrator\" to redirect programs.".into());
        }
        if self.error.is_some() {
            show_window(ctx);
        }
    }
}

impl eframe::App for App {
    /// Also runs while the window is hidden.
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if std::mem::take(&mut self.hide) {
            hide_window(ctx);
        }
        if let Some(t) = self.starting.take_if(|t| t.is_finished()) {
            let result = t.join().unwrap_or_else(|_| Err(anyhow::anyhow!("internal error")));
            self.started(result);
            if self.error.is_some() {
                show_window(ctx);
            }
        }
        if self.requests.toggle.swap(false, Relaxed) {
            self.toggle(ctx);
        }
        if self.starting.is_some() || self.engine.is_running() {
            // Keep looking while the window is hidden, when nothing else asks for it.
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        if let Some(why) = self.engine.failure() {
            self.error = Some(why.into());
            show_window(ctx);
        }
        let running = self.engine.is_running();
        let Some(tray) = &mut self.tray else { return };
        tray.show_state(running);
        if ctx.input(|i| i.viewport().close_requested())
            && self.profile.settings.close_to_tray
            && !self.requests.quit.load(Relaxed)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            hide_window(ctx);
        }
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Connections => self.connections(ui),
            Tab::Proxies => self.proxies(ui),
            Tab::Chains => self.chains(ui),
            Tab::Rules => self.rules(ui),
            Tab::Settings => {
                ScrollArea::vertical().auto_shrink(false).show(ui, |ui| self.settings(ui));
            }
            Tab::Log => self.log(ui),
            Tab::About => about(ui, &self.logo),
        });
        self.editor(&ctx);
        if let Some(e) = self.error.clone() {
            egui::Modal::new(egui::Id::unique("error")).show(&ctx, |ui| {
                ui.set_max_width(480.0);
                ui.colored_label(RED, e);
                if ui.button("OK").clicked() {
                    self.error = None;
                }
            });
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

/// egui's own font lacks some Vietnamese letters; Segoe UI and Arial have them all.
fn use_system_font(ctx: &egui::Context) {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let file = if MAC {
        "/System/Library/Fonts/Supplemental/Arial.ttf".into()
    } else {
        format!(r"{root}\Fonts\segoeui.ttf")
    };
    if let Ok(data) = std::fs::read(file) {
        let mut f = egui::FontDefinitions::default();
        f.font_data.insert("system".into(), Arc::new(egui::FontData::from_owned(data)));
        f.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "system".into());
        ctx.set_fonts(f);
    }
}

fn icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!(
        "../../assets/msix/Square44x44Logo.targetsize-256.png"
    ))
    .expect("the bundled icon is a valid PNG")
}

fn main() {
    let has = |arg| std::env::args().any(|a| a == arg);
    #[cfg(windows)]
    let restarted = has(process::RESTARTED);
    #[cfg(target_os = "macos")]
    let restarted = false;
    let autostart = has(autostart::ARGUMENT);
    let patience = Duration::from_secs(if restarted { 10 } else { 0 });
    if !process::claim_single_instance("hproxee-window", patience) {
        if autostart {
            return;
        }
        rfd::MessageDialog::new()
            .set_title("hproxee")
            .set_description(if MAC {
                "hproxee is already running. Look for its icon in the menu bar."
            } else {
                "hproxee is already running. Look for its icon next to the clock; \
                 it may be behind the ^ arrow."
            })
            .show();
        return;
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1050.0, 620.0])
            .with_icon(icon())
            .with_active(!autostart),
        ..Default::default()
    };
    let result = eframe::run_native(
        "hproxee",
        options,
        Box::new(|cc| {
            use_system_font(&cc.egui_ctx);
            Ok(Box::new(App::new(&cc.egui_ctx, autostart)?))
        }),
    );
    if let Err(e) = result {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("hproxee")
            .set_description(e.to_string())
            .show();
    }
}
