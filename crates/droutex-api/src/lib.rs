//! Private HTTPS management entry point for Control Plane authentication.
mod auth;
mod listener;

pub use listener::{ManagementConfig, ManagementError, serve_management};
