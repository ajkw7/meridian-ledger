use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use meridian_core::{
    AccountType, CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, Direction,
    FaultInjector, FxQuote, PostEntryRequest, PostingInput, ReverseEntryRequest,
    verify_audit_chain,
};
use meridian_engine::{
    ChaosConfig, Reconciler, ReqwestTransport, WebhookDispatcher, run_chaos_campaign,
};
use meridian_server::{AppState, build_router};
use meridian_storage::SqliteLedgerStore;

#[derive(Parser)]
#[command(name = "meridian", about = "Double-Entry Financial Ledger CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP/JSON ledger server and background webhook dispatcher.
    Serve {
        #[arg(long, default_value = "meridian.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long, default_value_t = 500)]
        webhook_interval_ms: u64,
    },
    /// Run an end-to-end multi-currency, hold/capture, reversal, and audit demo.
    Demo {
        #[arg(long, default_value = "meridian-demo.db")]
        db: PathBuf,
    },
    /// Run internal reconciliation and exit non-zero if critical discrepancies exist.
    Reconcile {
        #[arg(long, default_value = "meridian.db")]
        db: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify the cryptographic SHA-256 audit hash chain.
    AuditVerify {
        #[arg(long, default_value = "meridian.db")]
        db: PathBuf,
    },
    /// Run a concurrent fault-injection chaos campaign and verify reconciliation.
    Chaos {
        #[arg(long, default_value_t = 300)]
        ops: usize,
        #[arg(long, default_value_t = 8)]
        workers: usize,
        #[arg(long, default_value_t = 0.15)]
        fault_rate: f64,
        #[arg(long, default_value_t = 0.25)]
        webhook_failure_rate: f64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Serve {
            db,
            bind,
            webhook_interval_ms,
        } => {
            let store = Arc::new(SqliteLedgerStore::open(&db)?);
            let reconciler = Arc::new(Reconciler::new(store.clone()));
            let transport = Arc::new(ReqwestTransport::new(Duration::from_secs(10))?);
            let dispatcher = Arc::new(WebhookDispatcher::new(
                store.clone(),
                transport,
                "server-dispatcher",
            ));

            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let disp_handle = tokio::spawn(
                dispatcher
                    .clone()
                    .run_loop(Duration::from_millis(webhook_interval_ms), shutdown_rx),
            );

            let state = AppState {
                store,
                reconciler,
                dispatcher,
            };
            let app = build_router(state);
            let listener = tokio::net::TcpListener::bind(&bind).await?;
            tracing::info!(addr = %bind, db = %db.display(), "meridian-ledger listening");

            axum::serve(listener, app).await?;
            let _ = shutdown_tx.send(true);
            let _ = disp_handle.await;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Demo { db } => {
            if db.exists() {
                std::fs::remove_file(&db)?;
            }
            let store = Arc::new(SqliteLedgerStore::open(&db)?);
            store.create_currency(&CreateCurrencyRequest {
                code: "USD".to_string(),
                exponent: 2,
                name: "US Dollar".to_string(),
            })?;
            store.create_currency(&CreateCurrencyRequest {
                code: "EUR".to_string(),
                exponent: 2,
                name: "Euro".to_string(),
            })?;

            let equity_usd = store.create_account(&CreateAccountRequest {
                code: "3000-EQUITY-USD".to_string(),
                name: "Capital USD".to_string(),
                account_type: AccountType::Equity,
                currency: "USD".to_string(),
                allow_negative: true,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })?;
            let alice_usd = store.create_account(&CreateAccountRequest {
                code: "1001-ALICE-USD".to_string(),
                name: "Alice USD".to_string(),
                account_type: AccountType::Asset,
                currency: "USD".to_string(),
                allow_negative: false,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })?;
            let merchant_usd = store.create_account(&CreateAccountRequest {
                code: "1002-MERCH-USD".to_string(),
                name: "Merchant USD".to_string(),
                account_type: AccountType::Asset,
                currency: "USD".to_string(),
                allow_negative: false,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })?;
            let fx_usd = store.create_account(&CreateAccountRequest {
                code: "1900-FX-USD".to_string(),
                name: "FX Clearing USD".to_string(),
                account_type: AccountType::Asset,
                currency: "USD".to_string(),
                allow_negative: true,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })?;
            let fx_eur = store.create_account(&CreateAccountRequest {
                code: "1900-FX-EUR".to_string(),
                name: "FX Clearing EUR".to_string(),
                account_type: AccountType::Asset,
                currency: "EUR".to_string(),
                allow_negative: true,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })?;
            let bob_eur = store.create_account(&CreateAccountRequest {
                code: "1003-BOB-EUR".to_string(),
                name: "Bob EUR".to_string(),
                account_type: AccountType::Asset,
                currency: "EUR".to_string(),
                allow_negative: false,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })?;

            // 1. Fund Alice with $1,000.00
            let fund_req = PostEntryRequest {
                idempotency_key: "demo-fund-alice".to_string(),
                description: "Initial deposit for Alice".to_string(),
                external_ref: Some("WIRE-001".to_string()),
                postings: vec![
                    PostingInput {
                        account_id: alice_usd.id.clone(),
                        direction: Direction::Debit,
                        amount: 100_000,
                        currency: "USD".to_string(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: equity_usd.id.clone(),
                        direction: Direction::Credit,
                        amount: 100_000,
                        currency: "USD".to_string(),
                        memo: None,
                    },
                ],
                pending: false,
                expected_versions: BTreeMap::new(),
                fx_quote: None,
                metadata: BTreeMap::new(),
                actor: "demo".to_string(),
            };
            let fund_res = store.post_entry(&fund_req)?;
            let replay_res = store.post_entry(&fund_req)?;
            assert_eq!(fund_res.entry.id, replay_res.entry.id);

            // 2. Atomic multi-currency FX conversion: $100.00 -> €92.00
            let fx_res = store.post_entry(&PostEntryRequest {
                idempotency_key: "demo-fx-usd-eur".to_string(),
                description: "Atomic FX conversion Alice USD -> Bob EUR".to_string(),
                external_ref: Some("FX-001".to_string()),
                postings: vec![
                    PostingInput {
                        account_id: alice_usd.id.clone(),
                        direction: Direction::Credit,
                        amount: 10_000,
                        currency: "USD".to_string(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: fx_usd.id.clone(),
                        direction: Direction::Debit,
                        amount: 10_000,
                        currency: "USD".to_string(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: fx_eur.id.clone(),
                        direction: Direction::Credit,
                        amount: 9_200,
                        currency: "EUR".to_string(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: bob_eur.id.clone(),
                        direction: Direction::Debit,
                        amount: 9_200,
                        currency: "EUR".to_string(),
                        memo: None,
                    },
                ],
                pending: false,
                expected_versions: BTreeMap::new(),
                fx_quote: Some(FxQuote {
                    base_currency: "USD".to_string(),
                    quote_currency: "EUR".to_string(),
                    rate_numerator: 92,
                    rate_denominator: 100,
                    clearing_account_codes: vec![
                        "1900-FX-USD".to_string(),
                        "1900-FX-EUR".to_string(),
                    ],
                }),
                metadata: BTreeMap::new(),
                actor: "demo".to_string(),
            })?;

            // 3. Two-phase hold ($200.00) + partial capture ($150.00)
            let hold = store.post_entry(&PostEntryRequest {
                idempotency_key: "demo-hold".to_string(),
                description: "Card auth hold".to_string(),
                external_ref: Some("AUTH-001".to_string()),
                postings: vec![
                    PostingInput {
                        account_id: alice_usd.id.clone(),
                        direction: Direction::Credit,
                        amount: 20_000,
                        currency: "USD".to_string(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: merchant_usd.id.clone(),
                        direction: Direction::Debit,
                        amount: 20_000,
                        currency: "USD".to_string(),
                        memo: None,
                    },
                ],
                pending: true,
                expected_versions: BTreeMap::new(),
                fx_quote: None,
                metadata: BTreeMap::new(),
                actor: "demo".to_string(),
            })?;
            store.capture_hold(&CaptureHoldRequest {
                idempotency_key: "demo-capture".to_string(),
                hold_entry_id: hold.entry.id,
                capture_amount: Some(15_000),
                actor: "demo".to_string(),
                expected_versions: BTreeMap::new(),
            })?;

            // 4. Reverse FX entry cleanly
            store.reverse_entry(&ReverseEntryRequest {
                idempotency_key: "demo-reverse-fx".to_string(),
                entry_id: fx_res.entry.id,
                reason: "customer requested cancellation".to_string(),
                actor: "demo".to_string(),
                expected_versions: BTreeMap::new(),
            })?;

            let audit = store.list_audit_records()?;
            let audit_check = verify_audit_chain(&audit);
            let reconciler = Reconciler::new(store);
            let report = reconciler.reconcile_internal(true)?;

            println!("=== Meridian Ledger Demo Complete ===");
            println!("DB: {}", db.display());
            println!("Idempotent replay verified: {}", replay_res.idempotent_replay);
            println!(
                "Audit chain valid: {} ({} records)",
                audit_check.valid, audit_check.records_checked
            );
            println!("Reconciliation healthy: {}", report.healthy);
            for tb in &report.trial_balance {
                println!(
                    "  {} | debits={} credits={} balanced={}",
                    tb.currency, tb.total_debits, tb.total_credits, tb.balanced
                );
            }

            if report.healthy && audit_check.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::Reconcile { db, json } => {
            let store = Arc::new(SqliteLedgerStore::open(&db)?);
            let reconciler = Reconciler::new(store);
            let report = reconciler.reconcile_internal(true)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "healthy={} entries={} accounts={} audit_records={} discrepancies={} reclaimed_leases={}",
                    report.healthy,
                    report.entries_checked,
                    report.accounts_checked,
                    report.audit_records_checked,
                    report.discrepancies.len(),
                    report.reclaimed_leases,
                );
                for d in &report.discrepancies {
                    println!("  [{:?}] {:?} ({}): {}", d.severity, d.kind, d.entity_id, d.details);
                }
            }
            if report.healthy {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::AuditVerify { db } => {
            let store = SqliteLedgerStore::open(&db)?;
            let records = store.list_audit_records()?;
            let res = verify_audit_chain(&records);
            println!("{}", serde_json::to_string_pretty(&res)?);
            if res.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::Chaos {
            ops,
            workers,
            fault_rate,
            webhook_failure_rate,
            seed,
        } => {
            let tmp = tempfile::tempdir()?;
            let db_path = tmp.path().join("chaos.db");
            let injector = Arc::new(FaultInjector::new_seeded(seed));
            let store = Arc::new(SqliteLedgerStore::open(&db_path)?.with_fault_injector(injector));
            let report = run_chaos_campaign(
                store,
                ChaosConfig {
                    seed,
                    workers,
                    operations: ops,
                    fault_rate,
                    webhook_failure_rate,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.reconciliation.healthy && report.webhook_signature_failures == 0 {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
    }
}
