//! The human CLI and MCP compile the same catalog and read-only resolver.
#[path = "../../../src/command_catalog.rs"]
mod shared;

pub(crate) use shared::{
    binary_path, catalog, guide_response, guide_suggestions, help_in_checkout, resolve_command,
    start_command_help, GUIDE_TOPICS, START_SOURCE,
};

#[cfg(test)]
pub(crate) use shared::guide;
