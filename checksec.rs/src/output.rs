#[cfg(feature = "color")]
use std::{
    env,
    io::{self, IsTerminal},
};

#[cfg(feature = "color")]
fn use_color(requested: bool, terminal: bool) -> bool {
    if !requested || env::var_os("NO_COLOR").is_some() {
        return false;
    }
    let forced = env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0");
    forced || (terminal && env::var_os("CLICOLOR").is_none_or(|v| v != "0"))
}

pub enum Format {
    Text,
    Json,
    JsonPretty,
}

pub struct Settings {
    #[cfg(feature = "color")]
    pub color: bool,
    pub format: Format,
    pub maps: bool,
    pub libraries: bool,
}

impl Settings {
    #[must_use]
    #[cfg(feature = "color")]
    pub fn set(
        color: bool,
        format: Format,
        maps: bool,
        libraries: bool,
    ) -> Self {
        let color = use_color(color, io::stdout().is_terminal());
        yansi::whenever(if color {
            yansi::Condition::DEFAULT
        } else {
            yansi::Condition::NEVER
        });
        Self { color, format, maps, libraries }
    }
    #[must_use]
    #[cfg(not(feature = "color"))]
    pub fn set(format: Format, maps: bool, libraries: bool) -> Self {
        Self { format, maps, libraries }
    }
}
