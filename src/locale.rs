use std::{cell::Cell, sync::OnceLock};

static ROWS: OnceLock<Vec<Vec<&'static str>>> = OnceLock::new();
thread_local! { static ACTIVE: Cell<usize> = const { Cell::new(0) }; }

#[repr(usize)]
#[derive(Clone, Copy)]
pub enum Text {
    ProgramName = 31,
    Size,
    InstalledOn,
    Total = 37,
    NoStoreApps = 38,
    Scanning,
    TracesFound,
    NoTraces,
    AllRemoved,
    DeletingTraces,
    StoppingRemoval,
    FileSystemCount,
    RegistryCount,
    Browse,
    Finish,
    Cancel,
    Close,
    UninstallFailed,
    ForceRemoval,
    RemoveEntry,
    CancelReview,
    RemoveEntryFailed,
    Ok,
    Yes,
    No,
    About,
    HtmlFiles,
    AllFiles,
    GeneratedByOn,
    InstalledPrograms,
    Unknown,
}

pub fn rows() -> &'static [Vec<&'static str>] {
    ROWS.get_or_init(|| {
        crate::LANG
            .lines()
            .map(|line| line.split('\t').collect())
            .collect()
    })
}

pub fn word(language: usize, slot: usize) -> &'static str {
    let rows = rows();
    rows.get(language)
        .and_then(|row| row.get(slot))
        .copied()
        .filter(|value| !value.is_empty())
        .or_else(|| rows.first().and_then(|row| row.get(slot)).copied())
        .unwrap_or_default()
}

pub fn select(language: usize) {
    ACTIVE.set(language);
}

pub fn text(key: Text) -> &'static str {
    word(ACTIVE.get(), key as usize)
}

pub fn right_to_left() -> bool {
    matches!(word(ACTIVE.get(), 0), "Arabic" | "Hebrew" | "Persian")
}

pub fn count(key: Text, count: usize) -> String {
    text(key).replacen("%d", &count.to_string(), 1)
}

pub fn description(key: Text) -> String {
    text(key).replace(r"\n", "\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wizard_follows_selected_language_and_keeps_count_substitution() {
        let it = rows().iter().position(|row| row[0] == "Italiano").unwrap();
        select(it);
        assert_ne!(text(Text::Scanning), word(0, Text::Scanning as usize));
        assert_eq!(text(Text::Yes), "Si");
        let files = count(Text::FileSystemCount, 5);
        assert!(files.contains('5') && !files.contains("%d"));
        assert!(!description(Text::UninstallFailed).contains(r"\n"));
    }
}
