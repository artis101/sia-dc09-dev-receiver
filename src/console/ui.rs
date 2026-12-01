//! Rendering. Everything that came off the wire goes through the toolkit's
//! escaping helpers before it reaches the terminal.

use super::{App, Category, Entry, Focus, PRESETS, Status, View};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Sparkline,
    Table, TableState, Tabs, Wrap,
};
use sia_dc09::decode::{Decoded, printable_line, show, show_bytes};
use sia_dc09::frame::{Content, Diag, Severity};
use sia_dc09::payload::Event;
use sia_dc09::timestamp::Timestamp;
use std::time::Duration;

const BG: Color = Color::Rgb(8, 10, 14);
const PANEL: Color = Color::Rgb(14, 17, 23);
const TEXT: Color = Color::Rgb(200, 211, 224);
const DIM: Color = Color::Rgb(92, 99, 112);
const FAINT: Color = Color::Rgb(48, 54, 64);
const GREEN: Color = Color::Rgb(57, 255, 20);
const CYAN: Color = Color::Rgb(0, 229, 255);
const MAGENTA: Color = Color::Rgb(255, 43, 214);
const AMBER: Color = Color::Rgb(255, 176, 0);
const RED: Color = Color::Rgb(255, 51, 85);
const BLUE: Color = Color::Rgb(90, 140, 255);
const TEAL: Color = Color::Rgb(0, 200, 160);

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

fn fg(c: Color) -> Style {
    Style::default().fg(c)
}

fn bold(c: Color) -> Style {
    Style::default().fg(c).add_modifier(Modifier::BOLD)
}

fn panel(title: &str, accent: Color, focused: bool) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(if focused {
            BorderType::Thick
        } else {
            BorderType::Rounded
        })
        .border_style(fg(if focused { accent } else { FAINT }))
        .title(Line::from(vec![
            Span::styled("┤ ", fg(FAINT)),
            Span::styled(title.to_string(), bold(accent)),
            Span::styled(" ├", fg(FAINT)),
        ]))
        .style(Style::default().bg(PANEL).fg(TEXT))
}

pub fn category_color(c: Category) -> Color {
    match c {
        Category::Alarm => RED,
        Category::Trouble => AMBER,
        Category::Restore => GREEN,
        Category::OpenClose => CYAN,
        Category::Test => BLUE,
        Category::Status => BLUE,
        Category::Info => DIM,
        Category::Supervision => DIM,
        Category::Unknown => MAGENTA,
    }
}

fn category_glyph(c: Category) -> &'static str {
    match c {
        Category::Alarm => "▲",
        Category::Trouble => "◆",
        Category::Restore => "●",
        Category::OpenClose => "◐",
        Category::Test => "◇",
        Category::Status => "◌",
        Category::Info => "i",
        Category::Supervision => "♥",
        Category::Unknown => "?",
    }
}

pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG)), area);
    let [header, body, telemetry, footer] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(10),
        Constraint::Length(5),
        Constraint::Length(2),
    ])
    .areas(area);
    draw_header(f, app, header);
    let [left, right] =
        Layout::horizontal([Constraint::Length(34), Constraint::Min(40)]).areas(body);
    if app.listening {
        draw_sources(f, app, left);
    } else {
        draw_keypad(f, app, left);
    }
    let [queue, detail] =
        Layout::vertical([Constraint::Percentage(42), Constraint::Percentage(58)]).areas(right);
    draw_queue(f, app, queue);
    draw_detail(f, app, detail);
    draw_telemetry(f, app, telemetry);
    draw_footer(f, app, footer);
}

/// A gradient from magenta to cyan, one colour per character.
fn gradient(text: &str, shift: u64) -> Vec<Span<'static>> {
    let n = text.chars().count().max(1) as f32;
    text.chars()
        .enumerate()
        .map(|(i, c)| {
            let t = ((i as f32 / n) + (shift % 64) as f32 / 64.0).fract();
            let t = if t > 0.5 { 1.0 - t } else { t } * 2.0;
            let lerp = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t) as u8;
            Span::styled(
                c.to_string(),
                Style::default()
                    .fg(Color::Rgb(lerp(255, 0), lerp(43, 229), lerp(214, 255)))
                    .add_modifier(Modifier::BOLD),
            )
        })
        .collect()
}

fn pill(label: &str, value: String, color: Color) -> Vec<Span<'static>> {
    vec![
        Span::styled(format!(" {label} "), Style::default().fg(BG).bg(color)),
        Span::styled(format!(" {value} "), Style::default().fg(color).bg(PANEL)),
        Span::raw(" "),
    ]
}

fn led(on: bool, color: Color) -> Span<'static> {
    if on {
        Span::styled("●", bold(color))
    } else {
        Span::styled("○", fg(FAINT))
    }
}

/// Human round-trip time: sub-millisecond on loopback, seconds on a bad link.
fn ms(d: Duration) -> String {
    let us = d.as_micros();
    if us < 10_000 {
        format!("{:.1}ms", us as f64 / 1000.0)
    } else if us < 10_000_000 {
        format!("{}ms", us / 1000)
    } else {
        format!("{}s", us / 1_000_000)
    }
}

fn recent(t: Option<std::time::Instant>, within: Duration) -> bool {
    t.is_some_and(|t| t.elapsed() < within)
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let now = Timestamp::now().to_string();
    let mut top = vec![Span::styled(" ▓▒░ ", fg(MAGENTA))];
    top.extend(gradient(
        if app.listening {
            "SIA//DC-09 STATION CONSOLE"
        } else {
            "SIA//DC-09 PANEL CONSOLE"
        },
        app.tick / 2,
    ));
    top.push(Span::styled(" ░▒▓", fg(CYAN)));
    top.push(Span::styled(
        if app.listening {
            "  you are the monitoring station · the panel reports in"
        } else {
            "  you are the panel · the station is watching"
        },
        fg(DIM),
    ));
    let up = app.started.elapsed().as_secs();
    let clock = format!(
        "UTC {}  up {:02}:{:02}:{:02} ",
        &now[..8],
        up / 3600,
        up / 60 % 60,
        up % 60
    );

    if app.listening {
        let mut pills = vec![
            Span::raw(" "),
            led(recent(app.last_rx, Duration::from_millis(400)), MAGENTA),
            Span::styled("RX ", fg(DIM)),
            led(recent(app.last_tx, Duration::from_millis(400)), GREEN),
            Span::styled("TX  ", fg(DIM)),
        ];
        pills.extend(pill("LISTEN", format!("tcp+udp {}", app.target), CYAN));
        let keys = app.keys.keys.len() + app.keys.accounts.len();
        pills.extend(if keys > 0 {
            pill("KEYS", format!("{keys} loaded ⚿"), GREEN)
        } else {
            pill("KEYS", "none — clear text only".into(), AMBER)
        });
        if let Some(m) = app.station_mode() {
            pills.extend(pill(
                "REPLY",
                m.label().into(),
                if m == super::StationMode::Auto || m == super::StationMode::Ack {
                    GREEN
                } else {
                    RED
                },
            ));
        }
        if let Some(fault) = app.station_fault() {
            pills.extend(pill(
                "FAULT",
                fault.label().into(),
                if fault == super::StationFault::None {
                    DIM
                } else {
                    RED
                },
            ));
        }
        if let Some(ip) = app.lan_ip {
            pills.extend(pill(
                "POINT PANEL AT",
                format!("{ip}:{}", app.listen_port()),
                MAGENTA,
            ));
        }
        let [l, r] =
            Layout::horizontal([Constraint::Min(10), Constraint::Length(clock.len() as u16)])
                .areas(Rect { height: 1, ..area });
        f.render_widget(Paragraph::new(Line::from(top)), l);
        f.render_widget(
            Paragraph::new(Span::styled(clock, fg(DIM))).alignment(Alignment::Right),
            r,
        );
        f.render_widget(
            Paragraph::new(Line::from(pills)),
            Rect {
                y: area.y + 1,
                height: 1,
                ..area
            },
        );
        return;
    }
    let crypto = match (&app.key, app.encrypt) {
        (Some(k), true) => (format!("AES-{} ⚿", k.bits()), GREEN),
        (Some(_), false) => ("PLAIN (key off)".to_string(), RED),
        (None, _) => ("PLAIN ⚠".to_string(), RED),
    };
    let mut pills = vec![
        Span::raw(" "),
        led(recent(app.last_tx, Duration::from_millis(250)), MAGENTA),
        Span::styled("TX ", fg(DIM)),
        led(recent(app.last_rx, Duration::from_millis(250)), GREEN),
        Span::styled("RX  ", fg(DIM)),
    ];
    pills.extend(pill(
        if app.udp { "UDP" } else { "TCP" },
        app.target.clone(),
        CYAN,
    ));
    pills.extend(pill("CRYPTO", crypto.0, crypto.1));
    pills.extend(pill("ACCT", show(&app.account), AMBER));
    pills.extend(pill("SEQ", format!("{:04}", app.seq), BLUE));
    pills.extend(pill(
        "FMT",
        (if app.cid { "ADM-CID" } else { "SIA-DCS" }).into(),
        TEAL,
    ));
    pills.extend(pill(
        "FAULT",
        app.fault.label().into(),
        if app.fault == super::Fault::None {
            DIM
        } else {
            RED
        },
    ));
    pills.extend(pill(
        "HB",
        app.heartbeat
            .map_or("off".into(), |d| format!("{}s", d.as_secs())),
        if app.heartbeat.is_some() { GREEN } else { DIM },
    ));
    pills.extend(pill(
        "STATION",
        app.station_mode()
            .map_or("remote".into(), |m| format!("built-in · {}", m.label())),
        MAGENTA,
    ));

    let [l, r] = Layout::horizontal([Constraint::Min(10), Constraint::Length(clock.len() as u16)])
        .areas(Rect { height: 1, ..area });
    f.render_widget(Paragraph::new(Line::from(top)), l);
    f.render_widget(
        Paragraph::new(Span::styled(clock, fg(DIM))).alignment(Alignment::Right),
        r,
    );
    f.render_widget(
        Paragraph::new(Line::from(pills)),
        Rect {
            y: area.y + 1,
            height: 1,
            ..area
        },
    );
}

fn draw_keypad(f: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == Focus::Keypad;
    let [pad, params] = Layout::vertical([
        Constraint::Length(PRESETS.len() as u16 + 2),
        Constraint::Min(8),
    ])
    .areas(area);
    let items: Vec<ListItem> = PRESETS
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let hot = match i {
                0..=8 => format!("{}", i + 1),
                9 => "0".into(),
                i if i == PRESETS.len() - 1 => "n".into(),
                _ => " ".into(),
            };
            let code = if i == PRESETS.len() - 1 {
                "NULL".to_string()
            } else if app.cid {
                p.cid.to_string()
            } else {
                p.sia.to_string()
            };
            let color = match p.sia {
                "BA" | "FA" | "PA" | "MA" | "HA" | "TA" => RED,
                "AT" | "YT" => AMBER,
                "AR" | "BR" | "FR" => GREEN,
                "CL" | "OP" => CYAN,
                "RP" => BLUE,
                _ => DIM,
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {hot} "), Style::default().fg(BG).bg(FAINT)),
                Span::styled(format!(" {:<17}", p.label), fg(TEXT)),
                Span::styled(format!("{code:>5}"), bold(color)),
            ]))
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.keypad));
    let list = List::new(items)
        .block(panel("PANEL KEYPAD", MAGENTA, focused))
        .highlight_style(if focused {
            Style::default().bg(Color::Rgb(60, 20, 55))
        } else {
            Style::default().bg(Color::Rgb(28, 30, 38))
        })
        .highlight_symbol(if focused { "▶" } else { " " });
    f.render_stateful_widget(list, pad, &mut state);

    let row = |k: &str, v: String, hint: &str| {
        Line::from(vec![
            Span::styled(format!(" {k:<9}"), fg(DIM)),
            Span::styled(format!("{v:<10}"), bold(TEXT)),
            Span::styled(hint.to_string(), fg(FAINT)),
        ])
    };
    let (state, state_color) = match app.armed {
        Some(true) => ("▣ ARMED", RED),
        Some(false) => ("□ DISARMED", GREEN),
        None => ("· unknown", DIM),
    };
    let next = if app.keypad == PRESETS.len() - 1 {
        "NULL []".to_string()
    } else {
        app.event_data(&PRESETS[app.keypad])
    };
    let lines = vec![
        Line::from(vec![
            Span::styled(format!(" {:<9}", "system"), fg(DIM)),
            Span::styled(state, bold(state_color)),
        ]),
        row("zone", format!("{:03}", app.zone), "[-/+]"),
        row("area", format!("{}", app.area), "[ [ / ] ]"),
        row("user", format!("{:03}", app.user), "[ < / > ]"),
        row(
            "routing",
            format!(
                "{}L{}",
                app.receiver
                    .as_deref()
                    .map_or(String::new(), |r| format!("R{} ", show(r))),
                show(&app.prefix)
            ),
            "",
        ),
        Line::from(vec![
            Span::styled(format!(" {:<9}", "next"), fg(DIM)),
            Span::styled(next, fg(GREEN)),
        ]),
    ];
    f.render_widget(
        Paragraph::new(lines).block(panel("PANEL STATE", AMBER, false)),
        params,
    );
}

fn delivery(app: &App, e: &Entry) -> (String, Style) {
    match &e.status {
        Status::Pending => (
            format!("{} sending", SPINNER[(app.tick as usize) % SPINNER.len()]),
            fg(AMBER),
        ),
        s if s.delivered() => ("✔ ACK".into(), bold(GREEN)),
        Status::Reply { .. } => (format!("✖ {}", e.status.token()), bold(RED)),
        Status::NoReply => ("⌛ TIMEOUT".into(), bold(AMBER)),
        Status::Failed(_) => ("✖ LINK".into(), bold(RED)),
        Status::Silent => ("· silent".into(), bold(AMBER)),
    }
}

/// Station mode: one line per account the panel reported for.
fn draw_sources(f: &mut Frame, app: &App, area: Rect) {
    struct Source {
        account: String,
        peer: String,
        count: usize,
        last: std::time::Instant,
        last_event: (Category, String),
        heartbeat: Option<std::time::Instant>,
    }
    let mut sources: Vec<Source> = Vec::new();
    for e in &app.entries {
        let (acct, event, _, _) = summarize(e);
        let peer = e.peer.clone().unwrap_or_default();
        match sources.iter_mut().find(|s| s.account == acct) {
            Some(s) => {
                s.count += 1;
                if e.category == Category::Supervision && s.heartbeat.is_none() {
                    s.heartbeat = Some(e.sent_at);
                }
            }
            None => sources.push(Source {
                account: acct,
                peer,
                count: 1,
                last: e.sent_at,
                last_event: (e.category, event),
                heartbeat: (e.category == Category::Supervision).then_some(e.sent_at),
            }),
        }
    }
    let ago = |t: std::time::Instant| {
        let s = t.elapsed().as_secs();
        if s < 60 {
            format!("{s}s ago")
        } else if s < 3600 {
            format!("{}m ago", s / 60)
        } else {
            format!("{}h ago", s / 3600)
        }
    };
    let [list, ctl] = Layout::vertical([Constraint::Min(6), Constraint::Length(9)]).areas(area);
    let mut lines = Vec::new();
    if sources.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled(" waiting for the panel…", fg(DIM)));
        lines.push(Line::raw(""));
        let spin = SPINNER[(app.tick as usize) % SPINNER.len()];
        lines.push(Line::styled(format!(" {spin} listening"), fg(CYAN)));
    }
    let width = area.width.saturating_sub(4) as usize;
    let clip = |s: String| -> String {
        if s.chars().count() > width {
            let mut c: String = s.chars().take(width.saturating_sub(1)).collect();
            c.push('…');
            c
        } else {
            s
        }
    };
    for src in &sources {
        lines.push(Line::from(vec![
            Span::styled(format!(" {}", src.account), bold(AMBER)),
            Span::styled(format!("  {} msg", src.count), fg(DIM)),
        ]));
        lines.push(Line::styled(
            clip(format!("  {}", printable_line(&src.peer))),
            fg(FAINT),
        ));
        let (cat, ev) = &src.last_event;
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {} ", category_glyph(*cat)),
                bold(category_color(*cat)),
            ),
            Span::styled(clip(printable_line(ev)), fg(TEXT)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(format!("  last {}", ago(src.last)), fg(DIM)),
            Span::styled(
                src.heartbeat
                    .map_or("  ♥ none yet".into(), |h| format!("  ♥ {}", ago(h))),
                fg(if src.heartbeat.is_some() {
                    GREEN
                } else {
                    FAINT
                }),
            ),
        ]));
        lines.push(Line::raw(""));
    }
    f.render_widget(
        Paragraph::new(lines).block(panel("REPORTING PANELS", MAGENTA, false)),
        list,
    );

    let row = |k: &str, v: String, c: Color| {
        Line::from(vec![
            Span::styled(format!(" {k:<8}"), fg(DIM)),
            Span::styled(clip(v), bold(c)),
        ])
    };
    let mode = app.station_mode().map_or("-", |m| m.label());
    let fault = app.station_fault().map_or("-", |f| f.label());
    let keys = app.keys.keys.len() + app.keys.accounts.len();
    let ctl_lines = vec![
        row("listen", app.target.clone(), CYAN),
        row("reply", format!("{mode}   [r]"), GREEN),
        row("fault", format!("{fault}   [f]"), AMBER),
        row(
            "keys",
            if keys > 0 {
                format!("{keys} loaded")
            } else {
                "none".into()
            },
            if keys > 0 { GREEN } else { AMBER },
        ),
        row(
            "panel →",
            app.lan_ip.map_or("this machine's IP".into(), |ip| {
                format!("{ip}:{}", app.listen_port())
            }),
            MAGENTA,
        ),
        Line::styled(" AUTO = real-station rules", fg(FAINT)),
    ];
    f.render_widget(
        Paragraph::new(ctl_lines).block(panel("STATION", CYAN, false)),
        ctl,
    );
}

/// Columns for the operator's alarm queue.
fn summarize(e: &Entry) -> (String, String, String, String) {
    let Ok(d) = &e.station else {
        return (
            "-".into(),
            "unparseable frame".into(),
            "-".into(),
            "-".into(),
        );
    };
    let acct = d.account().map_or("-".into(), |a| format!("#{}", show(a)));
    match d.payload.as_ref().map(|p| &p.event) {
        Some(Event::Sia(sia)) => {
            let area = sia
                .modifiers
                .iter()
                .find(|(m, _)| m == "ri")
                .map_or("-".into(), |(_, v)| show(v));
            match sia.events.first() {
                Some(ev) => {
                    let mut text = format!(
                        "{} {}",
                        show(&ev.code),
                        ev.description.unwrap_or("(unknown code)")
                    );
                    if sia.events.len() > 1 {
                        text.push_str(&format!(" (+{} more)", sia.events.len() - 1));
                    }
                    for t in &sia.text {
                        text.push_str(&format!(" “{}”", show(t)));
                    }
                    (acct, text, show(&ev.address), area)
                }
                None => (acct, "(no event)".into(), "-".into(), area),
            }
        }
        Some(Event::Cid(cid)) => (
            acct,
            cid.summary(),
            match cid.zone.as_str() {
                "000" => "-".into(),
                z if cid.address_is_user() => format!("U{}", show(z)),
                z => show(z),
            },
            match cid.group.as_str() {
                "00" => "-".into(),
                g => show(g),
            },
        ),
        Some(Event::Empty) if d.frame.id == "NULL" => (
            acct,
            "link supervision heartbeat".into(),
            "-".into(),
            "-".into(),
        ),
        Some(Event::Empty) => (acct, "(empty)".into(), "-".into(), "-".into()),
        Some(Event::Unknown(t)) => (acct, show(t), "-".into(), "-".into()),
        None if d.undecryptable => (acct, "⚿ cannot decrypt".into(), "-".into(), "-".into()),
        None => (acct, "(no data)".into(), "-".into(), "-".into()),
    }
}

fn draw_queue(f: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == Focus::Queue;
    let title = format!(
        "{} · ALARM QUEUE  [{}]",
        if app.listening {
            "INCOMING"
        } else {
            "MONITORING STATION"
        },
        app.entries.len()
    );
    let block = panel(&title, CYAN, focused);
    if app.entries.is_empty() {
        let msg = if app.listening {
            Text::from(vec![
                Line::raw(""),
                Line::from(Span::styled(
                    format!(
                        "  waiting for the panel — point it at {}:{} (TCP or UDP)",
                        app.lan_ip
                            .map_or("this machine".into(), |ip| ip.to_string()),
                        app.listen_port()
                    ),
                    fg(DIM),
                )),
                Line::from(Span::styled(
                    "  every message it sends lands here as the security company's operator sees it",
                    fg(FAINT),
                )),
            ])
        } else {
            Text::from(vec![
                Line::raw(""),
                Line::from(Span::styled(
                    "  no traffic yet — press 1 to trip zone 001, n for a heartbeat",
                    fg(DIM),
                )),
                Line::from(Span::styled(
                    "  every message you send lands here as the operator sees it",
                    fg(FAINT),
                )),
            ])
        };
        f.render_widget(Paragraph::new(msg).block(block), area);
        return;
    }
    let header = Row::new(
        [
            "TIME",
            "",
            "TYPE",
            "ACCOUNT",
            "EVENT",
            "ZONE",
            "AREA",
            if app.listening { "ANSWER" } else { "DELIVERY" },
            if app.listening { "VIA" } else { "RTT" },
        ]
        .map(|h| Cell::from(h).style(bold(DIM))),
    )
    .height(1);
    let rows = app.entries.iter().map(|e| {
        let color = category_color(e.category);
        let (acct, event, zone, area) = summarize(e);
        let (status, status_style) = delivery(app, e);
        let fresh = e.category == Category::Alarm && e.sent_at.elapsed() < Duration::from_secs(3);
        let glyph_style = if fresh && app.tick % 6 < 3 {
            Style::default().fg(BG).bg(RED).add_modifier(Modifier::BOLD)
        } else {
            bold(color)
        };
        let mut flags = String::new();
        if e.encrypted {
            flags.push('⚿');
        }
        if e.fault != super::Fault::None {
            flags.push('↯');
        }
        if e.duplicate {
            flags.push_str(" DUP");
        }
        Row::new(vec![
            Cell::from(e.clock.clone()).style(fg(DIM)),
            Cell::from(category_glyph(e.category)).style(glyph_style),
            Cell::from(e.category.label()).style(bold(color)),
            Cell::from(acct).style(fg(AMBER)),
            Cell::from(Line::from(vec![
                Span::styled(printable_line(&event), fg(TEXT)),
                Span::styled(format!(" {flags}"), fg(MAGENTA)),
            ])),
            Cell::from(zone).style(fg(TEXT)),
            Cell::from(area).style(fg(TEXT)),
            Cell::from(status).style(status_style),
            Cell::from(match &e.peer {
                Some(p) => p.split(' ').next().unwrap_or("").to_string(),
                None => e.rtt.map_or("".into(), ms),
            })
            .style(fg(DIM)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(1),
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Min(18),
            Constraint::Length(5),
            Constraint::Length(4),
            Constraint::Length(11),
            Constraint::Length(7),
        ],
    )
    .header(header)
    .block(block)
    .column_spacing(1)
    .row_highlight_style(if focused {
        Style::default().bg(Color::Rgb(10, 50, 60))
    } else {
        Style::default().bg(Color::Rgb(26, 30, 38))
    })
    .highlight_symbol(if focused { "▶" } else { " " });
    let mut state = TableState::default().with_selected(Some(app.selected));
    f.render_stateful_widget(table, area, &mut state);
}

fn diag_line(d: &Diag) -> Line<'static> {
    let (tag, color) = match d.severity {
        Severity::Error => ("ERR ", RED),
        Severity::Warning => ("WARN", AMBER),
        Severity::Note => ("NOTE", BLUE),
    };
    Line::from(vec![
        Span::styled(format!("  {tag} "), Style::default().fg(BG).bg(color)),
        Span::styled(format!(" {} ", d.code), bold(color)),
        Span::styled(printable_line(&d.message), fg(TEXT)),
    ])
}

fn kv(k: &str, v: impl Into<String>, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {k:<14}"), fg(DIM)),
        Span::styled(v.into(), bold(color)),
    ])
}

fn section(title: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled("── ", fg(FAINT)),
        Span::styled(title.to_string(), bold(color)),
        Span::styled(" ─────────────────────────────────────────", fg(FAINT)),
    ])
}

/// The toolkit's own multi-line description, dimmed labels and bright values.
fn rendered(d: &Decoded) -> Vec<Line<'static>> {
    d.render_text("  ", false)
        .lines()
        .map(|l| match l.split_once(": ") {
            Some((k, v)) => Line::from(vec![
                Span::styled(format!("{k}: "), fg(DIM)),
                Span::styled(v.to_string(), fg(TEXT)),
            ]),
            None => Line::styled(l.to_string(), fg(TEXT)),
        })
        .collect()
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = View::ALL
        .iter()
        .map(|v| Line::from(format!(" {} ", v.title())))
        .collect();
    let selected = View::ALL.iter().position(|v| *v == app.view).unwrap_or(0);
    let block = panel("INSPECT  ◂ v ▸", GREEN, false);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let [tabs, content] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(inner);
    f.render_widget(
        Tabs::new(titles)
            .select(selected)
            .style(fg(DIM))
            .highlight_style(
                Style::default()
                    .fg(BG)
                    .bg(GREEN)
                    .add_modifier(Modifier::BOLD),
            )
            .divider(Span::styled("│", fg(FAINT))),
        tabs,
    );

    let lines = match (app.view, app.selected_entry()) {
        (View::StationLog, _) => station_log(app, content.height),
        (_, None) => vec![
            Line::raw(""),
            Line::styled("  nothing selected — fire an event first", fg(DIM)),
        ],
        (View::Operator, Some(e)) => operator(e),
        (View::Wire, Some(e)) => wire(e),
        (View::Eavesdropper, Some(e)) => eavesdropper(e),
    };
    let scroll = if app.view == View::StationLog {
        0
    } else {
        app.scroll
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        content,
    );
}

fn reply_kind_color(token: &str) -> Color {
    match token {
        "ACK" => GREEN,
        "NAK" => AMBER,
        _ => RED,
    }
}

fn operator(e: &Entry) -> Vec<Line<'static>> {
    let color = category_color(e.category);
    let (acct, event, zone, area) = summarize(e);
    let mut out = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} {} ", category_glyph(e.category), e.category.label()),
                Style::default()
                    .fg(BG)
                    .bg(color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {}", printable_line(&event)), bold(color)),
        ]),
        Line::raw(""),
        kv("account", acct, AMBER),
        kv(
            if zone.starts_with('U') {
                "user"
            } else {
                "zone"
            },
            zone.trim_start_matches('U').to_string(),
            TEXT,
        ),
        kv("area / group", area, TEXT),
    ];
    if let Some(peer) = &e.peer {
        out.push(kv("from", printable_line(peer), TEXT));
    }
    if e.duplicate {
        out.push(kv(
            "duplicate",
            "seen within 2 min — the panel retransmitted (or a replay)",
            AMBER,
        ));
    }
    match &e.station {
        Ok(d) => {
            if let Some(ts) = d.timestamp {
                let skew = d
                    .skew
                    .map_or(String::new(), |s| format!("  (skew {s:+} s)"));
                out.push(kv(
                    "panel clock",
                    format!("{}{skew}", ts.iso()),
                    if d.timestamp_ok == Some(false) {
                        RED
                    } else {
                        TEXT
                    },
                ));
            }
            out.push(kv(
                "channel",
                if d.frame.encrypted {
                    match &d.decryption {
                        Some(x) => format!("encrypted · {}", x.key.describe()),
                        None => "encrypted · station has no working key".into(),
                    }
                } else {
                    "clear text".into()
                },
                if d.frame.encrypted && d.decryption.is_some() {
                    GREEN
                } else {
                    RED
                },
            ));
        }
        Err(err) => out.push(kv("frame", printable_line(&err.to_string()), RED)),
    }
    let verdict = e
        .verdict
        .map_or("silence (drops it)".to_string(), |k| k.token().into());
    out.push(kv(
        "standard says",
        verdict.clone(),
        reply_kind_color(verdict.as_str()),
    ));
    let got = match &e.status {
        Status::Pending => "waiting…".to_string(),
        Status::NoReply => "no reply — a real panel would retry, then dial backup".into(),
        Status::Failed(err) => format!("link error: {}", printable_line(err)),
        Status::Silent => "nothing — the panel will time out and retry".into(),
        s @ Status::Reply { .. } if e.message.is_none() => format!("{} sent back", s.token()),
        s @ Status::Reply { .. } => format!(
            "{}{}",
            s.token(),
            e.rtt.map_or(String::new(), |r| format!(" in {}", ms(r)))
        ),
    };
    out.push(kv(
        if e.message.is_none() {
            "we answered"
        } else {
            "station said"
        },
        got,
        if e.status.delivered() {
            GREEN
        } else if matches!(e.status, Status::Pending) {
            AMBER
        } else {
            RED
        },
    ));
    for n in &e.notes {
        out.push(kv("note", printable_line(n), AMBER));
    }
    out.push(Line::raw(""));
    match &e.station {
        Ok(d) => {
            out.push(section("STATION DECODE", CYAN));
            out.extend(rendered(d));
            if !d.diags.is_empty() {
                out.push(section("FINDINGS", AMBER));
                out.extend(d.diags.iter().map(diag_line));
            }
        }
        Err(err) => out.push(Line::styled(
            format!("  {}", printable_line(&err.to_string())),
            fg(RED),
        )),
    }
    out
}

/// Colour the parts of a frame: LF, CRC, length, ID, sequence, routing,
/// account, data or ciphertext, timestamp, CR.
pub fn frame_spans(bytes: &[u8], encrypted: bool) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut push = |b: &[u8], c: Color| {
        if !b.is_empty() {
            spans.push(Span::styled(show_bytes(b), fg(c)));
        }
    };
    let (body, lf, cr) = {
        let mut b = bytes;
        let lf = b.first() == Some(&b'\n');
        if lf {
            b = &b[1..];
        }
        let cr = b.last() == Some(&b'\r');
        if cr {
            b = &b[..b.len() - 1];
        }
        (b, lf, cr)
    };
    if lf {
        push(b"\n", FAINT);
    }
    let crc_end = body.len().min(4);
    push(&body[..crc_end], MAGENTA);
    let len_end = body.len().min(8);
    push(&body[crc_end..len_end], AMBER);
    let rest = &body[len_end..];
    // ID: "..."
    let id_end = if rest.first() == Some(&b'"') {
        rest[1..]
            .iter()
            .position(|&c| c == b'"')
            .map_or(rest.len(), |p| p + 2)
    } else {
        0
    };
    push(&rest[..id_end], CYAN);
    let rest = &rest[id_end..];
    let seq_end = rest
        .iter()
        .take(4)
        .take_while(|c| c.is_ascii_digit())
        .count();
    push(&rest[..seq_end], GREEN);
    let rest = &rest[seq_end..];
    let open = rest.iter().position(|&c| c == b'[').unwrap_or(rest.len());
    let header = &rest[..open];
    match header.iter().position(|&c| c == b'#') {
        Some(h) => {
            push(&header[..h], BLUE);
            push(&header[h..], AMBER);
        }
        None => push(header, BLUE),
    }
    let data = &rest[open..];
    if encrypted {
        push(data, TEAL);
    } else {
        let ts = data.iter().rposition(|&c| c == b'_').unwrap_or(data.len());
        push(&data[..ts], TEXT);
        push(&data[ts..], TEAL);
    }
    if cr {
        push(b"\r", FAINT);
    }
    spans
}

fn hexdump(bytes: &[u8]) -> Vec<Line<'static>> {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(i, chunk)| {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02X}")).collect();
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if (0x20..0x7F).contains(&b) {
                        b as char
                    } else {
                        '·'
                    }
                })
                .collect();
            Line::from(vec![
                Span::styled(format!("  {:04X}  ", i * 16), fg(FAINT)),
                Span::styled(format!("{:<48}", hex.join(" ")), fg(GREEN)),
                Span::styled(format!(" {ascii}"), fg(DIM)),
            ])
        })
        .collect()
}

fn wire(e: &Entry) -> Vec<Line<'static>> {
    let mut out = vec![
        section(
            &format!(">> PANEL → STATION  ({} bytes)", e.frame.len()),
            MAGENTA,
        ),
        Line::from(frame_spans(&e.frame, e.encrypted)),
        Line::from(vec![
            Span::styled("  ", fg(DIM)),
            Span::styled("CRC ", fg(MAGENTA)),
            Span::styled("LEN ", fg(AMBER)),
            Span::styled("\"ID\" ", fg(CYAN)),
            Span::styled("SEQ ", fg(GREEN)),
            Span::styled("R/L ", fg(BLUE)),
            Span::styled("#ACCT ", fg(AMBER)),
            Span::styled(
                if e.encrypted { "CIPHERTEXT" } else { "[DATA]" },
                fg(if e.encrypted { TEAL } else { TEXT }),
            ),
            Span::styled(if e.encrypted { "" } else { " _TIMESTAMP" }, fg(TEAL)),
        ]),
        Line::raw(""),
    ];
    out.extend(hexdump(&e.frame));
    out.push(Line::raw(""));
    match &e.status {
        Status::Reply { raw, decoded } => {
            let mut wire = vec![b'\n'];
            wire.extend_from_slice(raw);
            wire.push(b'\r');
            let enc = matches!(decoded.as_ref(), Ok((d, _)) if d.frame.encrypted);
            out.push(section(
                &format!("<< STATION → PANEL  ({} bytes)", wire.len()),
                GREEN,
            ));
            out.push(Line::from(frame_spans(&wire, enc)));
            out.push(Line::raw(""));
            match decoded.as_ref() {
                Ok((d, problems)) => {
                    out.extend(rendered(d));
                    for p in d.diags.iter().chain(problems) {
                        out.push(diag_line(p));
                    }
                    if e.message.is_some() && problems.is_empty() && !d.has_errors() {
                        out.push(Line::styled(
                            "  reply checks out: sequence, account and routing echoed",
                            fg(GREEN),
                        ));
                    }
                }
                Err(err) => out.push(Line::styled(
                    format!("  unparseable reply: {}", printable_line(&err.to_string())),
                    fg(RED),
                )),
            }
        }
        Status::Pending => out.push(section("<< waiting for the station…", AMBER)),
        Status::NoReply => out.push(section("<< nothing came back before the timeout", AMBER)),
        Status::Failed(err) => out.push(section(
            &format!("<< link error: {}", printable_line(err)),
            RED,
        )),
        Status::Silent => out.push(section(
            "<< the station stayed silent — the panel will time out and retry",
            AMBER,
        )),
    }
    out
}

fn eavesdropper(e: &Entry) -> Vec<Line<'static>> {
    let d = match &e.eavesdropper {
        Ok(d) => d,
        Err(err) => return vec![Line::styled(printable_line(&err.to_string()), fg(RED))],
    };
    let f = &d.frame;
    let mut out = vec![
        Line::styled(
            "  What anyone between the panel and the station (same LAN, ISP, a tap) reads off the wire:",
            fg(DIM),
        ),
        Line::raw(""),
        section("IN THE CLEAR", RED),
        kv("message type", show(&f.id), RED),
        kv(
            "account",
            f.account.as_deref().map_or("-".into(), show),
            RED,
        ),
        kv("sequence", show(&f.seq), RED),
        kv(
            "routing",
            format!(
                "R{} L{}",
                f.receiver.as_deref().map_or("-".into(), show),
                f.prefix.as_deref().map_or("-".into(), show)
            ),
            RED,
        ),
        kv(
            "size + timing",
            format!("{} bytes, sent {}", e.frame.len(), e.clock),
            RED,
        ),
    ];
    match (&f.content, &d.payload) {
        (Content::Encrypted { hex, .. }, _) => {
            out.push(kv(
                "ciphertext",
                format!("{} bytes of AES-CBC", hex.len() / 2),
                TEAL,
            ));
            out.push(Line::raw(""));
            out.push(section("HIDDEN BY ENCRYPTION", GREEN));
            out.push(kv("event", "code, zone, area, user", GREEN));
            out.push(kv("timestamp", "inside the ciphertext", GREEN));
            out.push(Line::raw(""));
            out.push(section("WHAT THAT DOES NOT BUY YOU", AMBER));
            out.push(Line::styled(
                "  · the account, message type and sequence still leak — and a burst of traffic right",
                fg(TEXT),
            ));
            out.push(Line::styled(
                "    after a door opens is its own tell.",
                fg(TEXT),
            ));
            out.push(Line::styled(
                "  · DC-09 AES-CBC has no MAC: content is private, but integrity rests on the pad,",
                fg(TEXT),
            ));
            out.push(Line::styled(
                "    the timestamp window and the station's checks (see SECURITY.md).",
                fg(TEXT),
            ));
        }
        (_, Some(p)) => {
            let what = match &p.event {
                Event::Empty => {
                    "nothing — a heartbeat, but it proves the panel is alive".to_string()
                }
                _ => d.event_summary(),
            };
            out.push(kv("EVENT", printable_line(&what), RED));
            if let Some(ts) = d.timestamp {
                out.push(kv("timestamp", ts.iso(), RED));
            }
            out.push(Line::raw(""));
            out.push(Line::from(vec![Span::styled(
                "  ⚠ CLEAR TEXT: the whole event is readable, and anyone who can reach the station's",
                bold(RED),
            )]));
            out.push(Line::styled(
                if e.message.is_some() {
                    "    port can forge one just like it (or a fake 'all clear'). Press e to encrypt."
                } else {
                    "    port can forge one just like it (or a fake 'all clear'). Turn on encryption in the panel."
                },
                bold(RED),
            ));
        }
        _ => {}
    }
    out
}

fn station_log(app: &App, height: u16) -> Vec<Line<'static>> {
    if app.station.is_none() {
        return vec![
            Line::raw(""),
            Line::styled(
                "  the station is remote: its screen is not ours to see.",
                fg(DIM),
            ),
            Line::styled(
                "  the OPERATOR tab shows how it decodes your frames with the same key,",
                fg(DIM),
            ),
            Line::styled("  and WIRE shows exactly what it sent back.", fg(DIM)),
        ];
    }
    let skip = app.station_log.len().saturating_sub(height as usize);
    app.station_log
        .iter()
        .skip(skip)
        .map(|l| {
            let color = if l.contains(" >> ") {
                CYAN
            } else if l.contains(" << ") {
                GREEN
            } else if l.contains('!') || l.contains("REFUSED") || l.contains("rejected") {
                AMBER
            } else if l.starts_with('[') {
                DIM
            } else {
                TEXT
            };
            Line::styled(l.clone(), fg(color))
        })
        .collect()
}

fn draw_telemetry(f: &mut Frame, app: &App, area: Rect) {
    let [stats, spark] =
        Layout::horizontal([Constraint::Length(72), Constraint::Min(10)]).areas(area);
    let s = &app.stats;
    let rate = if s.sent > 0 {
        s.acked as f64 * 100.0 / s.sent as f64
    } else {
        0.0
    };
    let (avg, max) = if app.rtt_history.is_empty() {
        (0, 0)
    } else {
        (
            app.rtt_history.iter().sum::<u64>() / app.rtt_history.len() as u64,
            app.rtt_history.iter().copied().max().unwrap_or(0),
        )
    };
    let counter = |k: &str, v: u64, c: Color| {
        vec![
            Span::styled(format!(" {k} "), fg(DIM)),
            Span::styled(format!("{v:<4}"), bold(c)),
        ]
    };
    let mut l1 = Vec::new();
    if app.listening {
        l1.extend(counter("RX", s.sent, MAGENTA));
        l1.extend(counter("ACK", s.acked, GREEN));
        l1.extend(counter("NAK/DUH", s.refused, RED));
        l1.extend(counter("SILENT", s.timeouts, AMBER));
        l1.extend(counter("DUP", s.duplicates, AMBER));
    } else {
        l1.extend(counter("TX", s.sent, MAGENTA));
        l1.extend(counter("ACK", s.acked, GREEN));
        l1.extend(counter("REFUSED", s.refused, RED));
        l1.extend(counter("TIMEOUT", s.timeouts, AMBER));
        l1.extend(counter("LINK ERR", s.errors, RED));
    }
    let bar_w = 24usize;
    let filled = ((rate / 100.0) * bar_w as f64).round() as usize;
    let l2 = Line::from(vec![
        Span::styled(
            if app.listening {
                " accepted "
            } else {
                " delivery "
            },
            fg(DIM),
        ),
        Span::styled("█".repeat(filled), fg(GREEN)),
        Span::styled("░".repeat(bar_w - filled), fg(FAINT)),
        Span::styled(format!(" {rate:5.1}%"), bold(TEXT)),
        Span::styled(
            if app.listening {
                String::new()
            } else {
                format!(
                    "  rtt avg {} max {}",
                    ms(Duration::from_micros(avg)),
                    ms(Duration::from_micros(max))
                )
            },
            fg(DIM),
        ),
    ]);
    f.render_widget(
        Paragraph::new(vec![Line::from(l1), l2]).block(panel("TELEMETRY", BLUE, false)),
        stats,
    );
    let cols = spark.width.saturating_sub(2) as usize;
    let (data, title): (Vec<u64>, &str) = if app.listening {
        // Messages per 10 s, newest on the right.
        let mut buckets = vec![0u64; cols];
        for t in &app.arrivals {
            let age = (t.elapsed().as_secs() / 10) as usize;
            if age < cols {
                buckets[cols - 1 - age] += 1;
            }
        }
        (buckets, "TRAFFIC · per 10 s")
    } else {
        (
            app.rtt_history
                .iter()
                .rev()
                .take(cols)
                .rev()
                .copied()
                .collect(),
            "ROUND TRIP",
        )
    };
    f.render_widget(
        Sparkline::default()
            .block(panel(title, BLUE, false))
            .data(&data)
            .style(fg(CYAN)),
        spark,
    );
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let top = Rect { height: 1, ..area };
    let bottom = Rect {
        y: area.y + 1,
        height: 1,
        ..area
    };
    if let Some(input) = &app.input {
        f.render_widget(Clear, top);
        let cursor = if app.tick % 8 < 4 { "█" } else { " " };
        let hint = if app.cid {
            "Contact ID, e.g. 1130 01 005"
        } else {
            "SIA, e.g. Nri1/BA001 or Nri2/FA012^Kitchen^"
        };
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" CUSTOM EVENT ", Style::default().fg(BG).bg(MAGENTA)),
                Span::styled(format!(" #{}|", show(&app.account)), fg(DIM)),
                Span::styled(input.clone(), bold(GREEN)),
                Span::styled(cursor, fg(GREEN)),
                Span::styled(format!("   {hint} · enter send · esc cancel"), fg(DIM)),
            ])),
            top,
        );
    } else if let Some((at, msg)) = &app.flash {
        if at.elapsed() < Duration::from_secs(5) {
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" ▶ ", bold(GREEN)),
                    Span::styled(msg.clone(), fg(GREEN)),
                ])),
                top,
            );
        }
    }
    let station_keys: &[(&str, &str)] = &[
        ("q", "quit"),
        ("↑↓", "select"),
        ("g", "newest"),
        ("v/tab", "inspect"),
        ("PgUp/PgDn", "scroll"),
        ("r", "reply mode"),
        ("f", "station fault"),
        ("x", "clear"),
    ];
    let panel_keys: &[(&str, &str)] = &[
        ("q", "quit"),
        ("1-0", "fire"),
        ("⏎", "keypad"),
        ("n", "heartbeat"),
        ("c", "custom"),
        ("tab", "focus"),
        ("v", "inspect"),
        ("e", "crypto"),
        ("m", "SIA/CID"),
        ("t", "tcp/udp"),
        ("f", "fault"),
        ("r", "station reply"),
        ("h", "auto-HB"),
        ("±", "zone"),
        ("[]", "area"),
        ("<>", "user"),
        ("x", "clear"),
    ];
    let keys = if app.listening {
        station_keys
    } else {
        panel_keys
    };
    let mut spans = Vec::new();
    for (k, v) in keys {
        spans.push(Span::styled(
            format!(" {k} "),
            Style::default().fg(BG).bg(DIM),
        ));
        spans.push(Span::styled(format!(" {v} "), fg(DIM)));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), bottom);
}
