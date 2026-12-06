use crate::{health, host, integrity, network, privacy, scan};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::{
    layout::{Constraint, Layout},
    style::{Color, Style},
    widgets::{Block, Paragraph, Tabs},
};
use std::{
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

const VIEWS: &[&str] = &[
    "Overview",
    "Privacy",
    "Scanner",
    "Threat history",
    "Incidents",
    "Quarantine",
    "Network",
    "Processes",
    "Health",
    "Freeze diagnostics",
    "Integrity",
    "Settings",
];

fn content(view: usize, state: &Path) -> Result<Vec<String>> {
    Ok(match VIEWS[view] {
        "Overview" => crate::status::report(state),
        "Privacy" => privacy::report(state)?,
        "Scanner" => {
            let mut lines = crate::status::report(state);
            lines.push(String::new());
            lines.push("Manual scan: sentinel scan <path> [--daemon] [--yara-rules <file>]".into());
            lines.push("System traversal: sentinel scan --system --daemon".into());
            lines
        }
        "Threat history" => {
            let lines = host::history(state, "events.jsonl")?;
            if lines.is_empty() {
                vec!["No local events recorded.".into()]
            } else {
                lines
            }
        }
        "Incidents" => crate::incidents::report(state)?,
        "Quarantine" => {
            let mut lines = scan::list(state)?;
            lines.push("CLI: sentinel quarantine restore <id> <destination> --confirm".into());
            lines.push("CLI: sentinel quarantine delete <id> --confirm".into());
            lines
        }
        "Network" => network::report(state)?,
        "Processes" => health::processes(),
        "Health" => health::report(),
        "Freeze diagnostics" => {
            let mut lines = health::diagnose(true)?;
            lines.extend(health::pressure_diagnosis(state, true));
            lines.extend(health::memory_diagnosis(state));
            lines
        }
        "Integrity" => integrity::check(state)?,
        "Settings" => {
            let allow = privacy::allowlist(state)?;
            let mut lines = vec![
                format!("State directory: {}", host::safe(&state.to_string_lossy())),
                "trusted-apps.txt: one exact executable path per line, mode 0600.".into(),
                "allow-sha256.txt: one complete approved digest per line, mode 0600.".into(),
            ];
            lines.extend(allow.iter().map(|path| host::safe(&path.to_string_lossy())));
            lines
        }
        _ => unreachable!(),
    })
}

pub fn run(state: PathBuf) -> Result<()> {
    let (request, requests) = mpsc::channel::<usize>();
    let (results, result) = mpsc::channel();
    std::thread::spawn(move || {
        while let Ok(view) = requests.recv() {
            let lines = content(view, &state)
                .unwrap_or_else(|error| vec![format!("Unavailable: {error:#}")]);
            if results.send((view, lines)).is_err() {
                break;
            }
        }
    });
    let terminal = ratatui::try_init()?;
    let outcome = draw(terminal, request, result);
    let restore = ratatui::try_restore();
    outcome?;
    restore?;
    Ok(())
}

fn draw(
    mut terminal: ratatui::DefaultTerminal,
    request: mpsc::Sender<usize>,
    result: mpsc::Receiver<(usize, Vec<String>)>,
) -> Result<()> {
    let mut view = 0;
    let mut scroll = 0;
    let mut horizontal = 0_u16;
    let mut waiting = false;
    let mut refresh = true;
    let mut lines = Vec::new();
    let mut refreshed = Instant::now();
    loop {
        if let Ok((completed, data)) = result.try_recv() {
            waiting = false;
            if completed == view {
                lines = data;
                refreshed = Instant::now();
            }
        }
        let interval = match VIEWS[view] {
            "Health" => 5,
            "Overview" | "Scanner" | "Privacy" | "Network" | "Incidents" | "Threat history" => 15,
            _ => u64::MAX,
        };
        if refreshed.elapsed() >= Duration::from_secs(interval) && !waiting {
            refresh = true;
        }
        if refresh && !waiting {
            request.send(view)?;
            refresh = false;
            waiting = true;
        }
        terminal.draw(|frame| {
            let [title, tabs, body, footer] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(1),
                Constraint::Length(1),
            ])
            .areas(frame.area());
            let position = format!("SENTINEL   {}/{} · {}", view + 1, VIEWS.len(), VIEWS[view]);
            frame.render_widget(
                Paragraph::new(position).style(Style::default().fg(Color::Cyan)),
                title,
            );
            let start = view.saturating_sub(1);
            let visible_tabs = VIEWS.iter().skip(start).take(4).copied();
            frame.render_widget(
                Tabs::new(visible_tabs)
                    .select(view - start)
                    .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan)),
                tabs,
            );
            let visible = if waiting && lines.is_empty() {
                "Reading real host data…".into()
            } else {
                lines.join("\n")
            };
            frame.render_widget(
                Paragraph::new(visible)
                    .block(Block::bordered())
                    .scroll((scroll, horizontal)),
                body,
            );
            frame.render_widget(
                Paragraph::new("Tab/←/→ view  ↑/↓ scroll  h/l pan  r refresh  q quit"),
                footer,
            );
        })?;
        if !event::poll(Duration::from_millis(if waiting { 150 } else { 750 }))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::BackTab => {
                view = (view
                    + if matches!(key.code, KeyCode::Left | KeyCode::BackTab) {
                        VIEWS.len() - 1
                    } else {
                        1
                    })
                    % VIEWS.len();
                lines.clear();
                scroll = 0;
                horizontal = 0;
                refresh = true;
            }
            KeyCode::Char('r') => refresh = true,
            KeyCode::Char('h') => horizontal = horizontal.saturating_sub(12),
            KeyCode::Char('l') => {
                let width = lines.iter().map(String::len).max().unwrap_or(0);
                horizontal = horizontal
                    .saturating_add(12)
                    .min(u16::try_from(width.saturating_sub(1)).unwrap_or(u16::MAX));
            }
            KeyCode::Up => scroll = scroll.saturating_sub(1),
            KeyCode::Down => {
                scroll = scroll
                    .saturating_add(1)
                    .min(lines.len().saturating_sub(1) as u16)
            }
            _ => (),
        }
    }
}
