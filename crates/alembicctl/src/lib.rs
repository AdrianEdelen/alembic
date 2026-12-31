//! Minimal, GUI-wrappable workstation CLI library for the Alembic Control API.

#![deny(unsafe_code)]

mod cli;
mod client;
mod commands;
mod ignore;
mod transfer;
#[allow(unsafe_code)]
mod tty;

pub use alembic_control_api::DEFAULT_CONTROL_SOCKET;
pub use cli::{
    AgentOpts, CliError, Command, GlobalOpts, ImportOpts, OverrideSignOpts, ParsedCli,
    PromptChoice, RunOpts, parse_cli, parse_egress, usage_text,
};
pub use commands::{execute, load_signing_key_file, run_agent_interactive, run_agent_with_stdin};
