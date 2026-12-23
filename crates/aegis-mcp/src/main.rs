//! AegisNet Model Context Protocol (MCP) server: read-only network forensics over stdio.
//!
//! Stdout carries nothing but JSON-RPC messages; every log line goes to stderr.

mod protocol;
mod resources;
mod tools;

use std::env;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_ansi(false)
        .with_env_filter("aegis_mcp=info")
        .init();

    let db = database_path(env::args_os().skip(1))?;
    tracing::info!(db = %db.display(), "serving MCP over stdio");
    protocol::serve(io::stdin().lock(), io::stdout().lock(), &db)
}

/// `--db <path>`, else `AEGISNET_DB_PATH`, else the database of the installed app.
fn database_path(mut args: impl Iterator<Item = OsString>) -> Result<PathBuf> {
    match (args.next(), args.next(), args.next()) {
        (None, ..) => {}
        (Some(flag), Some(path), None) if flag == "--db" => return Ok(path.into()),
        _ => bail!("usage: aegis-mcp [--db <path>]"),
    }
    if let Some(path) = env::var_os("AEGISNET_DB_PATH").filter(|path| !path.is_empty()) {
        return Ok(path.into());
    }
    let app_data = env::var_os("APPDATA").context("APPDATA is not set, pass --db <path>")?;
    Ok(Path::new(&app_data).join("AegisNet").join("aegisnet.db"))
}
