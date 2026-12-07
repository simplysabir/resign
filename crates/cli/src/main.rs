//! `resign`: a command-line wallet for Resign.

mod amount;
mod chain;
mod commands;
mod keys;
mod security;
mod signature_log;
mod wallet_file;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use solana_address::Address;

use crate::amount::parse_sol;
use crate::wallet_file::Cluster;

#[derive(Parser)]
#[command(
    name = "resign",
    about = "A Solana wallet whose spending key is a hash-based signature."
)]
struct Cli {
    /// Path of the wallet file.
    #[arg(long, global = true, default_value = "resign-wallet.json")]
    wallet: PathBuf,

    /// Keypair that pays transaction fees. Defaults to the Solana CLI keypair.
    #[arg(long, global = true)]
    fee_payer: Option<PathBuf>,

    /// RPC URL. Defaults to the public endpoint of the wallet's cluster.
    #[arg(long, global = true)]
    url: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new wallet file with a fresh random master seed.
    New {
        /// Address of the deployed Resign program.
        #[arg(long)]
        program_id: Address,
        #[arg(long, value_enum, default_value_t = Cluster::Devnet)]
        cluster: Cluster,
    },
    /// Create the wallet account on-chain. The fee payer pays its rent.
    Init,
    /// Show the wallet's address, balance, and how much its current key has signed.
    Status,
    /// Send SOL from the wallet.
    Send {
        /// Recipient address.
        #[arg(long)]
        to: Address,
        /// Amount in SOL, for example 0.25.
        #[arg(long, value_parser = parse_sol)]
        sol: u64,
    },
    /// Submit the last signed intent again with a fresh blockhash, without signing anything new.
    Resend,
    /// Move the wallet to its next key without moving any SOL.
    Rotate,
    /// Print how the cost of forging a signature drops as one key signs more messages.
    Params,
    /// Demonstrations.
    #[command(subcommand)]
    Demo(Demo),
}

#[derive(Subcommand)]
enum Demo {
    /// Sign four different transfers with the same key and show that only one lands.
    DoubleSign,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let options = commands::Options {
        wallet_path: cli.wallet,
        fee_payer_path: cli.fee_payer,
        rpc_url: cli.url,
    };
    match cli.command {
        Command::New {
            program_id,
            cluster,
        } => commands::new_wallet(&options, program_id, cluster),
        Command::Init => commands::init(&options),
        Command::Status => commands::status(&options),
        Command::Send { to, sol } => commands::send(&options, to, sol),
        Command::Resend => commands::resend(&options),
        Command::Rotate => commands::rotate(&options),
        Command::Params => {
            commands::params();
            Ok(())
        }
        Command::Demo(Demo::DoubleSign) => commands::demo_double_sign(&options),
    }
}
