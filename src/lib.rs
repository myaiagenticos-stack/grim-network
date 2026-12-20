//! GRIM Network Intelligence Engine — MCP/API control layer over the
//! user's existing installed Nmap. Zero external crates.

pub mod cli;
pub mod json;
pub mod mcp;
pub mod nmap;
pub mod policy;
pub mod store;

pub const VERSION: &str = "1.0.0";
