use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use meridian_core::{
    AccountType, CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, Direction,
    FaultInjector, FxQuote, LedgerError, PostEntryRequest, PostingInput, ReverseEntryRequest,
    verify_audit_chain,
};
use meridian_engine::{
    ChaosConfig, HoldExpirer, Reconciler, ReqwestTransport, WebhookDispatcher, run_chaos_campaign,
};
use meridian_server::{AppState, ServerConfig, build_router_with_config};
use meridian_storage::SqliteLedgerStore;

#[derive(Parser)]
#[command(name = "meridian", about = "Double-Entry Financial Ledger CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// The existing ledger a command reads.
#[derive(clap::Args)]
struct LedgerSource {
    /// SQLite ledger file [default: meridian.db]
    #[arg(long)]
    db: Option<PathBuf>,
    /// PostgreSQL ledger. Without this and --db, MERIDIAN_DATABASE_URL is used if it is set.
    // The variable is read in `postgres_url`: declared here, it would look like the flag and clash
    // with an explicit --db.
    #[cfg(feature = "postgres")]
    #[arg(long, conflicts_with = "db")]
    database_url: Option<String>,
}

impl LedgerSource {
    fn open_sqlite(&self) -> Result<SqliteLedgerStore, LedgerError> {
        SqliteLedgerStore::open_existing(self.db.as_deref().unwrap_or(Path::new("meridian.db")))
    }

    #[cfg(feature = "postgres")]
    fn postgres_url(&self) -> Option<String> {
        if self.db.is_some() {
            return None;
        }
        let from_env = || std::env::var("MERIDIAN_DATABASE_URL").ok();
        self.database_url
            .clone()
            .or_else(|| from_env().filter(|url| !url.is_empty()))
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP/JSON ledger server and background webhook dispatcher and hold expiry.
    ///
    /// Set MERIDIAN_AUTH_TOKEN to require `Authorization: Bearer <token>`. A token is mandatory
    /// when binding to a non-loopback address.
    Serve {
        #[arg(long, default_value = "meridian.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..))]
        webhook_interval_ms: u64,
        /// How often to release the funds of expired holds.
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..))]
        hold_expiry_interval_ms: u64,
        /// Allow webhooks to loopback, private and link-local addresses.
        #[arg(long)]
        allow_internal_webhooks: bool,
    },
    /// Run an end-to-end multi-currency, hold/capture, reversal, and audit demo.
    Demo {
        #[arg(long, default_value = "meridian-demo.db")]
        db: PathBuf,
        /// Delete and replace the database file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Run internal reconciliation and exit non-zero if critical discrepancies exist.
    Reconcile {
        #[command(flatten)]
        source: LedgerSource,
        #[arg(long)]
        json: bool,
    },
    /// Verify the cryptographic SHA-256 audit hash chain.
    AuditVerify {
        #[command(flatten)]
        source: LedgerSource,
    },
    /// Prove and verify a balanced multi-currency batch extending GENESIS_HASH with Groth16.
    ZkDemo,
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
    /// Create the ledger tables in a PostgreSQL database, or upgrade those of an older version.
    ///
    /// The other commands that use PostgreSQL never change its tables. Does nothing if they are up
    /// to date.
    #[cfg(feature = "postgres")]
    Migrate {
        #[arg(long, env = "MERIDIAN_DATABASE_URL", hide_env_values = true)]
        database_url: String,
    },
    /// Stream logical replication CDC events from PostgreSQL (`outbox_events` and `audit_log`) as NDJSON.
    ///
    /// The database must hold a ledger, see `migrate`.
    #[cfg(feature = "postgres")]
    Cdc {
        #[arg(long, env = "MERIDIAN_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long, default_value = "meridian_cdc_pub")]
        publication: String,
        #[arg(long, default_value = "meridian_cdc_slot")]
        slot: String,
        #[arg(long, default_value_t = 256)]
        batch_size: i32,
        #[arg(long, default_value_t = 250)]
        poll_interval_ms: u64,
        #[arg(long)]
        once: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if matches!(cli.command, Commands::ZkDemo) {
        return match run_zk_demo() {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    // Commands print their results, some as JSON, to stdout.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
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
            hold_expiry_interval_ms,
            allow_internal_webhooks,
        } => {
            let config = ServerConfig {
                auth_token: std::env::var("MERIDIAN_AUTH_TOKEN")
                    .ok()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty()),
                allow_internal_webhooks,
            };
            let addrs: Vec<_> = tokio::net::lookup_host(&bind).await?.collect();
            config
                .check_bind(&addrs)
                .map_err(|e| format!("{e}; set MERIDIAN_AUTH_TOKEN"))?;

            let store = Arc::new(SqliteLedgerStore::open(&db)?);
            let reconciler = Arc::new(Reconciler::new(store.clone()));
            let transport = Arc::new(if allow_internal_webhooks {
                ReqwestTransport::allowing_internal_targets(Duration::from_secs(10))?
            } else {
                ReqwestTransport::new(Duration::from_secs(10))?
            });
            let dispatcher = Arc::new(WebhookDispatcher::new(
                store.clone(),
                transport,
                "server-dispatcher",
            ));

            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let disp_handle = tokio::spawn(dispatcher.clone().run_loop(
                Duration::from_millis(webhook_interval_ms),
                shutdown_rx.clone(),
            ));
            let expiry_handle = tokio::spawn(
                Arc::new(HoldExpirer::new(store.clone()))
                    .run_loop(Duration::from_millis(hold_expiry_interval_ms), shutdown_rx),
            );

            let state = AppState {
                store,
                reconciler,
                dispatcher,
            };
            let app = build_router_with_config(state, config);
            let listener = tokio::net::TcpListener::bind(addrs.as_slice()).await?;
            tracing::info!(addr = %bind, db = %db.display(), "meridian-ledger listening");

            axum::serve(listener, app).await?;
            let _ = shutdown_tx.send(true);
            let _ = disp_handle.await;
            let _ = expiry_handle.await;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Demo { db, force } => {
            if db.exists() {
                if !force {
                    return Err(format!(
                        "{} already exists; pass --force to delete and replace it",
                        db.display()
                    )
                    .into());
                }
                std::fs::remove_file(&db)?;
                for suffix in ["-wal", "-shm"] {
                    let mut sidecar = db.clone().into_os_string();
                    sidecar.push(suffix);
                    if std::fs::exists(&sidecar)? {
                        std::fs::remove_file(&sidecar)?;
                    }
                }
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
                expires_at: None,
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
                expires_at: None,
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
                expires_at: None,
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
            println!(
                "Idempotent replay verified: {}",
                replay_res.idempotent_replay
            );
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
        Commands::Reconcile { source, json } => {
            #[cfg(feature = "postgres")]
            let report = if let Some(url) = source.postgres_url() {
                let store = meridian_storage::PostgresLedgerStore::connect_existing(&url).await?;
                let reclaimed = store.reclaim_stale_leases().await?;
                let snapshot = store.read_snapshot().await?;
                meridian_engine::reconcile_snapshot(snapshot, reclaimed)?
            } else {
                let store = Arc::new(source.open_sqlite()?);
                Reconciler::new(store).reconcile_internal(true)?
            };
            #[cfg(not(feature = "postgres"))]
            let report = {
                let store = Arc::new(source.open_sqlite()?);
                Reconciler::new(store).reconcile_internal(true)?
            };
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
                    println!(
                        "  [{:?}] {:?} ({}): {}",
                        d.severity, d.kind, d.entity_id, d.details
                    );
                }
            }
            if report.healthy {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::AuditVerify { source } => {
            #[cfg(feature = "postgres")]
            let records = if let Some(url) = source.postgres_url() {
                let store = meridian_storage::PostgresLedgerStore::connect_existing(&url).await?;
                store.list_audit_records().await?
            } else {
                source.open_sqlite()?.list_audit_records()?
            };
            #[cfg(not(feature = "postgres"))]
            let records = source.open_sqlite()?.list_audit_records()?;
            let res = verify_audit_chain(&records);
            println!("{}", serde_json::to_string_pretty(&res)?);
            if res.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::ZkDemo => run_zk_demo(),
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
        #[cfg(feature = "postgres")]
        Commands::Migrate { database_url } => {
            meridian_storage::PostgresLedgerStore::connect(&database_url).await?;
            println!("The ledger tables are up to date.");
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "postgres")]
        Commands::Cdc {
            database_url,
            publication,
            slot,
            batch_size,
            poll_interval_ms,
            once,
        } => {
            use std::io::Write;

            use meridian_storage::{CdcConfig, PgCdcConsumer, PostgresLedgerStore};
            let store = PostgresLedgerStore::connect_existing(&database_url).await?;
            let config = CdcConfig {
                publication,
                slot_name: slot,
                batch_size,
                poll_interval: Duration::from_millis(poll_interval_ms),
            };
            let mut consumer = PgCdcConsumer::new(store.pool().clone(), config)?;
            consumer.ensure_publication_and_slot().await?;
            loop {
                let batch = consumer.poll_batch().await?;
                {
                    let mut out = std::io::stdout().lock();
                    for event in &batch.events {
                        writeln!(out, "{}", serde_json::to_string(event)?)?;
                    }
                    // A failed write ends the command here, before the batch is acknowledged.
                    out.flush()?;
                }
                consumer.acknowledge(&batch).await?;
                if once {
                    break;
                }
                tokio::time::sleep(consumer.config().poll_interval).await;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_zk_demo() -> Result<ExitCode, Box<dyn std::error::Error>> {
    use std::time::Instant;

    use meridian_core::GENESIS_HASH;
    use meridian_zk::{
        BatchWitness, EntryWitness, PostingWitness, build_zk_audit_batch, parse_hash_hex,
        prove_batch, setup_batch_circuit, verify_batch,
    };

    let prev_hash = parse_hash_hex(GENESIS_HASH)?;
    let witness = BatchWitness {
        prev_hash,
        start_seq: 1,
        entries: [
            EntryWitness {
                timestamp: *b"2026-12-30T12:00:00Z",
                actor: *b"zkdemo01",
                entity_id: *b"je-0000000000001",
                postings: [
                    PostingWitness::active(*b"USD", false, 100_000),
                    PostingWitness::active(*b"USD", true, 100_000),
                    PostingWitness::inactive(),
                    PostingWitness::inactive(),
                ],
            },
            EntryWitness {
                timestamp: *b"2026-12-30T12:00:01Z",
                actor: *b"zkdemo01",
                entity_id: *b"je-0000000000002",
                postings: [
                    PostingWitness::active(*b"USD", true, 10_000),
                    PostingWitness::active(*b"USD", false, 10_000),
                    PostingWitness::active(*b"EUR", true, 9_200),
                    PostingWitness::active(*b"EUR", false, 9_200),
                ],
            },
        ],
    };

    let (records, _final_hash) =
        build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;
    let audit_check = verify_audit_chain(&records);

    // Demo-only deterministic seed; production callers must pass a CSPRNG.
    let mut rng =
        <meridian_zk::StdRng as meridian_zk::SeedableRng>::seed_from_u64(0x2026_1230_0000_0001);
    let setup_start = Instant::now();
    let (pk, vk) = setup_batch_circuit(&mut rng)?;
    let setup_ms = setup_start.elapsed().as_millis();

    let prove_start = Instant::now();
    let (proof, public_inputs) = prove_batch(&pk, &witness, &mut rng)?;
    let prove_ms = prove_start.elapsed().as_millis();

    let verify_start = Instant::now();
    let zk_valid = verify_batch(&vk, &public_inputs, &proof)?;
    let verify_ms = verify_start.elapsed().as_millis();

    println!("=== Meridian Ledger ZK Demo (Groth16 BN254) ===");
    println!("Constraints: {}", pk.num_constraints);
    println!("Instance vars: {}", pk.num_instance_variables);
    println!("Witness vars: {}", pk.num_witness_variables);
    println!("Proof bytes (compressed): {}", proof.bytes.len());
    println!("Setup time: {setup_ms} ms");
    println!("Prove time: {prove_ms} ms");
    println!("Verify time: {verify_ms} ms");
    println!(
        "meridian-core verify_audit_chain: {} ({} records)",
        audit_check.valid, audit_check.records_checked
    );
    println!("meridian-zk verify_batch: {zk_valid}");
    println!(
        "prev_hash: {}",
        meridian_zk::format_hash_hex(&public_inputs.prev_hash)
    );
    println!(
        "new_hash:  {}",
        meridian_zk::format_hash_hex(&public_inputs.new_hash)
    );
    println!("start_seq: {}", public_inputs.start_seq);

    if audit_check.valid && zk_valid {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}
