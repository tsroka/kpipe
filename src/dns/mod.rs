#[cfg(target_os = "linux")]
pub mod forward_linux;
#[cfg(target_os = "macos")]
pub mod forward_macos;
pub mod intercept;
pub mod query;
pub mod resolver;
pub mod watch;
