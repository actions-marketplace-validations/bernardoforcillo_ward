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
        Commands::Scan(args) => commands::scan::run(*args),
        Commands::Doctor(args) => commands::doctor::run(args),
        Commands::Kev(args) => commands::kev::run(args),
        Commands::Report(args) => commands::report::run(args),
        Commands::Sbom(SbomCommand::Verify(args)) => commands::verify::run(args),
        Commands::Sbom(SbomCommand::Lint(args)) => commands::lint::run(args),
    }
}
