use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::Utc;
use meridian_core::{
    AccountType, DeliveryStatus, Direction, Discrepancy, DiscrepancyKind, EntryStatus,
    ExternalReconStatus, ExternalReconciliationItem, ExternalReconciliationReport,
    ExternalStatementLine, LedgerError, ReconciliationReport, Severity, TrialBalanceCurrency,
    normal_delta, verify_audit_chain,
};
use meridian_storage::SqliteLedgerStore;

pub struct Reconciler {
    store: Arc<SqliteLedgerStore>,
}

impl Reconciler {
    pub fn new(store: Arc<SqliteLedgerStore>) -> Self {
        Self { store }
    }

    pub fn reconcile_internal(
        &self,
        auto_reclaim_leases: bool,
    ) -> Result<ReconciliationReport, LedgerError> {
        let reclaimed_leases = if auto_reclaim_leases {
            self.store.reclaim_stale_leases()?
        } else {
            0
        };

        let accounts = self.store.list_accounts()?;
        let entries = self.store.all_journal_entries_with_postings()?;
        let audit_records = self.store.list_audit_records()?;
        let outbox_events = self.store.list_outbox_events()?;
        let idempotency_records = self.store.list_idempotency_records()?;
        let deliveries = self.store.list_deliveries(None)?;

        let mut discrepancies = Vec::new();
        let accounts_by_id: BTreeMap<String, _> =
            accounts.iter().map(|a| (a.id.clone(), a)).collect();

        // Track expected balances per account from journal entries + postings.
        let mut expected_posted: BTreeMap<String, i128> = BTreeMap::new();
        let mut expected_pending_inc: BTreeMap<String, i128> = BTreeMap::new();
        let mut expected_pending_dec: BTreeMap<String, i128> = BTreeMap::new();
        let mut entry_ids: BTreeSet<String> = BTreeSet::new();

        // Track trial balance debit/credit totals per currency for Posted entries.
        let mut tb_totals: BTreeMap<String, (i128, i128)> = BTreeMap::new();

        for entry in &entries {
            entry_ids.insert(entry.id.clone());

            // 1. Every journal entry (regardless of status) must balance to zero per currency.
            let mut per_curr: BTreeMap<String, (i128, i128)> = BTreeMap::new();
            for p in &entry.postings {
                let slot = per_curr.entry(p.currency.clone()).or_insert((0, 0));
                let amt = i128::from(p.amount);
                match p.direction {
                    Direction::Debit => slot.0 += amt,
                    Direction::Credit => slot.1 += amt,
                }
            }
            for (curr, (dr, cr)) in per_curr {
                if dr != cr {
                    discrepancies.push(Discrepancy {
                        kind: DiscrepancyKind::UnbalancedJournalEntry,
                        severity: Severity::Critical,
                        entity_id: entry.id.clone(),
                        details: format!("journal entry is unbalanced in {curr}"),
                        expected: Some(format!("debits == credits ({dr})")),
                        actual: Some(format!("debits={dr}, credits={cr}")),
                    });
                }
            }

            // 2. Recompute posted and pending balances.
            match entry.status {
                EntryStatus::Posted => {
                    for p in &entry.postings {
                        let tb = tb_totals.entry(p.currency.clone()).or_insert((0, 0));
                        match p.direction {
                            Direction::Debit => tb.0 += i128::from(p.amount),
                            Direction::Credit => tb.1 += i128::from(p.amount),
                        }
                        if let Some(acct) = accounts_by_id.get(&p.account_id) {
                            let nd = i128::from(normal_delta(
                                acct.account_type,
                                p.direction,
                                p.amount,
                            )?);
                            *expected_posted.entry(acct.id.clone()).or_insert(0) += nd;
                        }
                    }
                }
                EntryStatus::Pending => {
                    for p in &entry.postings {
                        if let Some(acct) = accounts_by_id.get(&p.account_id) {
                            let nd = i128::from(normal_delta(
                                acct.account_type,
                                p.direction,
                                p.amount,
                            )?);
                            if nd >= 0 {
                                *expected_pending_inc.entry(acct.id.clone()).or_insert(0) += nd;
                            } else {
                                *expected_pending_dec.entry(acct.id.clone()).or_insert(0) += -nd;
                            }
                        }
                    }
                }
                EntryStatus::Captured | EntryStatus::Voided => {
                    // Captured holds settled into a separate Posted entry; Voided holds were released.
                }
            }
        }

        // 3. Compare cached account balances against recomputed balances + accumulate trial balance by type.
        let mut tb_by_type: BTreeMap<String, TrialBalanceCurrency> = BTreeMap::new();
        for (curr, (dr, cr)) in &tb_totals {
            tb_by_type.insert(
                curr.clone(),
                TrialBalanceCurrency {
                    currency: curr.clone(),
                    total_debits: *dr,
                    total_credits: *cr,
                    assets: 0,
                    liabilities: 0,
                    equity: 0,
                    revenue: 0,
                    expenses: 0,
                    balanced: false,
                },
            );
        }

        for acct in &accounts {
            let exp_p = *expected_posted.get(&acct.id).unwrap_or(&0);
            if i128::from(acct.posted_balance) != exp_p {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::AccountBalanceDrift,
                    severity: Severity::Critical,
                    entity_id: acct.id.clone(),
                    details: format!("cached posted_balance drift on account {}", acct.code),
                    expected: Some(exp_p.to_string()),
                    actual: Some(acct.posted_balance.to_string()),
                });
            }

            let exp_inc = *expected_pending_inc.get(&acct.id).unwrap_or(&0);
            let exp_dec = *expected_pending_dec.get(&acct.id).unwrap_or(&0);
            if i128::from(acct.pending_increase) != exp_inc
                || i128::from(acct.pending_decrease) != exp_dec
            {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::PendingBalanceDrift,
                    severity: Severity::Critical,
                    entity_id: acct.id.clone(),
                    details: format!("cached pending balance drift on account {}", acct.code),
                    expected: Some(format!("inc={exp_inc}, dec={exp_dec}")),
                    actual: Some(format!(
                        "inc={}, dec={}",
                        acct.pending_increase, acct.pending_decrease
                    )),
                });
            }

            let tb = tb_by_type
                .entry(acct.currency.clone())
                .or_insert_with(|| TrialBalanceCurrency {
                    currency: acct.currency.clone(),
                    total_debits: 0,
                    total_credits: 0,
                    assets: 0,
                    liabilities: 0,
                    equity: 0,
                    revenue: 0,
                    expenses: 0,
                    balanced: false,
                });
            match acct.account_type {
                AccountType::Asset => tb.assets += exp_p,
                AccountType::Liability => tb.liabilities += exp_p,
                AccountType::Equity => tb.equity += exp_p,
                AccountType::Revenue => tb.revenue += exp_p,
                AccountType::Expense => tb.expenses += exp_p,
            }
        }

        // 4. Verify fundamental accounting equation per currency.
        let mut trial_balance = Vec::with_capacity(tb_by_type.len());
        for (_, mut tb) in tb_by_type {
            let lhs = tb.assets + tb.expenses;
            let rhs = tb.liabilities + tb.equity + tb.revenue;
            tb.balanced = tb.total_debits == tb.total_credits && lhs == rhs;
            if !tb.balanced {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::TrialBalanceMismatch,
                    severity: Severity::Critical,
                    entity_id: tb.currency.clone(),
                    details: format!("trial balance mismatch for currency {}", tb.currency),
                    expected: Some(format!("dr==cr and lhs==rhs ({lhs})")),
                    actual: Some(format!(
                        "dr={}, cr={}, lhs={lhs}, rhs={rhs}",
                        tb.total_debits, tb.total_credits
                    )),
                });
            }
            trial_balance.push(tb);
        }

        // 5. Verify cryptographic audit hash chain.
        let audit_check = verify_audit_chain(&audit_records);
        if !audit_check.valid {
            discrepancies.push(Discrepancy {
                kind: DiscrepancyKind::AuditChainBroken,
                severity: Severity::Critical,
                entity_id: audit_check
                    .first_invalid_seq
                    .map(|s| format!("audit_seq_{s}"))
                    .unwrap_or_else(|| "audit_log".to_string()),
                details: audit_check
                    .reason
                    .unwrap_or_else(|| "audit hash chain invalid".to_string()),
                expected: Some("valid SHA-256 hash chain".to_string()),
                actual: Some("broken chain".to_string()),
            });
        }

        // 6. Verify every journal entry has an outbox event.
        let outbox_aggregates: BTreeSet<&str> = outbox_events
            .iter()
            .map(|e| e.aggregate_id.as_str())
            .collect();
        for entry in &entries {
            if !outbox_aggregates.contains(entry.id.as_str()) {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::MissingOutboxEvent,
                    severity: Severity::Critical,
                    entity_id: entry.id.clone(),
                    details: format!("journal entry {} has no outbox event", entry.id),
                    expected: Some("at least 1 outbox event".to_string()),
                    actual: Some("0".to_string()),
                });
            }
        }

        // 7. Verify idempotency records do not orphan journal_entry_id.
        for rec in &idempotency_records {
            if let Some(eid) = &rec.journal_entry_id
                && !entry_ids.contains(eid)
            {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::OrphanedIdempotencyKey,
                    severity: Severity::Critical,
                    entity_id: format!("{}:{}", rec.scope, rec.idempotency_key),
                    details: format!("idempotency key references missing entry {eid}"),
                    expected: Some(eid.clone()),
                    actual: Some("missing".to_string()),
                });
            }
        }

        // 8. Surface webhook warnings (dead letters & stale in-flight leases).
        let now = Utc::now();
        for d in &deliveries {
            if d.status == DeliveryStatus::DeadLetter {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::DeadLetteredDelivery,
                    severity: Severity::Warning,
                    entity_id: d.id.clone(),
                    details: format!(
                        "webhook delivery dead-lettered after {} attempts: {}",
                        d.attempts,
                        d.last_error.clone().unwrap_or_default()
                    ),
                    expected: Some("delivered".to_string()),
                    actual: Some("dead_letter".to_string()),
                });
            } else if d.status == DeliveryStatus::InFlight
                && let Some(until) = d.locked_until
                && until <= now
            {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::StaleInFlightDelivery,
                    severity: Severity::Warning,
                    entity_id: d.id.clone(),
                    details: "webhook delivery lease expired while in_flight".to_string(),
                    expected: Some("active lease or delivered".to_string()),
                    actual: Some("expired in_flight".to_string()),
                });
            }
        }

        let healthy = discrepancies
            .iter()
            .all(|d| d.severity != Severity::Critical);

        Ok(ReconciliationReport {
            generated_at: now,
            healthy,
            entries_checked: entries.len(),
            accounts_checked: accounts.len(),
            audit_records_checked: audit_records.len(),
            outbox_events_checked: outbox_events.len(),
            trial_balance,
            discrepancies,
            reclaimed_leases,
        })
    }

    pub fn reconcile_external_statement(
        &self,
        account_id: &str,
        lines: &[ExternalStatementLine],
    ) -> Result<ExternalReconciliationReport, LedgerError> {
        let acct = self.store.get_account(account_id)?;
        let entries = self.store.all_journal_entries_with_postings()?;

        let mut ledger_by_ref: BTreeMap<String, (String, i64)> = BTreeMap::new();
        for entry in entries {
            if entry.status != EntryStatus::Posted {
                continue;
            }
            let Some(ext_ref) = entry.external_ref else {
                continue;
            };
            for p in entry.postings {
                if p.account_id == acct.id {
                    let slot = ledger_by_ref
                        .entry(ext_ref.clone())
                        .or_insert_with(|| (p.currency.clone(), 0));
                    slot.1 += p.amount;
                }
            }
        }

        let mut external_by_ref: BTreeMap<String, (String, i64)> = BTreeMap::new();
        for line in lines {
            external_by_ref.insert(line.external_ref.clone(), (line.currency.clone(), line.amount));
        }

        let mut all_refs: BTreeSet<String> = BTreeSet::new();
        all_refs.extend(ledger_by_ref.keys().cloned());
        all_refs.extend(external_by_ref.keys().cloned());

        let mut items = Vec::new();
        let mut matched_count = 0;
        let mut mismatch_count = 0;
        let mut missing_in_ledger_count = 0;
        let mut missing_in_external_count = 0;

        for ext_ref in all_refs {
            match (ledger_by_ref.get(&ext_ref), external_by_ref.get(&ext_ref)) {
                (Some((l_curr, l_amt)), Some((_, e_amt))) if l_amt == e_amt => {
                    matched_count += 1;
                    items.push(ExternalReconciliationItem {
                        status: ExternalReconStatus::Matched,
                        external_ref: ext_ref,
                        currency: l_curr.clone(),
                        ledger_amount: Some(*l_amt),
                        external_amount: Some(*e_amt),
                    });
                }
                (Some((l_curr, l_amt)), Some((_, e_amt))) => {
                    mismatch_count += 1;
                    items.push(ExternalReconciliationItem {
                        status: ExternalReconStatus::AmountMismatch,
                        external_ref: ext_ref,
                        currency: l_curr.clone(),
                        ledger_amount: Some(*l_amt),
                        external_amount: Some(*e_amt),
                    });
                }
                (None, Some((e_curr, e_amt))) => {
                    missing_in_ledger_count += 1;
                    items.push(ExternalReconciliationItem {
                        status: ExternalReconStatus::MissingInLedger,
                        external_ref: ext_ref,
                        currency: e_curr.clone(),
                        ledger_amount: None,
                        external_amount: Some(*e_amt),
                    });
                }
                (Some((l_curr, l_amt)), None) => {
                    missing_in_external_count += 1;
                    items.push(ExternalReconciliationItem {
                        status: ExternalReconStatus::MissingInExternal,
                        external_ref: ext_ref,
                        currency: l_curr.clone(),
                        ledger_amount: Some(*l_amt),
                        external_amount: None,
                    });
                }
                (None, None) => {}
            }
        }

        Ok(ExternalReconciliationReport {
            account_id: acct.id,
            generated_at: Utc::now(),
            matched_count,
            mismatch_count,
            missing_in_ledger_count,
            missing_in_external_count,
            items,
        })
    }
}
