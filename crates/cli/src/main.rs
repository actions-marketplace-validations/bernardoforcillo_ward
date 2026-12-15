mod cli;
mod commands;
mod guide;
mod render;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Commands, SbomCommand};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => commands::scan::run(*args, cli.log),
        Commands::Doctor => commands::doctor::run(),
        Commands::Update => commands::update::run(cli.log),
        Commands::Report(args) => commands::report::run(args, cli.log),
        Commands::Sbom(SbomCommand::Verify(args)) => commands::verify::run(args),
        Commands::Sbom(SbomCommand::Lint(args)) => commands::lint::run(args),
    }
}
