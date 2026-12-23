use meridian_core::LedgerError;
use rusqlite::{Connection, Row, ToSql, params};
use serde::Deserialize;

use crate::sqlite::map_sqlite_err;

pub const MAX_PAGE_LIMIT: u32 = 1000;

/// Which part of a list to read. The default reads all of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct PageRequest {
    /// At most this many items, from 1 to [`MAX_PAGE_LIMIT`].
    pub limit: Option<u32>,
    /// Start after the item named by an earlier page's [`Page::next`].
    pub after: Option<String>,
}

impl PageRequest {
    pub(crate) fn check_limit(&self) -> Result<(), LedgerError> {
        if let Some(limit) = self.limit
            && !(1..=MAX_PAGE_LIMIT).contains(&limit)
        {
            return Err(LedgerError::InvalidInput(format!(
                "limit must be 1..={MAX_PAGE_LIMIT}, got {limit}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Set when more items follow: pass it as [`PageRequest::after`] to read them.
    pub next: Option<String>,
}

/// A list that can be read whole or page by page. Everything but `filter_arg` is trusted SQL.
pub(crate) struct ListQuery<'a> {
    /// `SELECT ... FROM ...`, without a `WHERE`.
    pub select: &'a str,
    /// Condition every item meets, or empty. `?1` stands for `filter_arg`.
    pub filter: &'a str,
    pub filter_arg: Option<&'a str>,
    /// The listed table, with its alias if `select` uses one.
    pub table: &'a str,
    /// Column whose value identifies an item and serves as its cursor.
    pub id: &'a str,
    /// Columns to sort by. Together they must be unique, or pages could skip items.
    pub order: &'a str,
}

impl ListQuery<'_> {
    pub fn fetch<T>(
        &self,
        conn: &Connection,
        page: &PageRequest,
        map_row: fn(&Row<'_>) -> rusqlite::Result<T>,
        cursor_of: fn(&T) -> String,
    ) -> Result<Page<T>, LedgerError> {
        let Self {
            select,
            filter,
            filter_arg,
            table,
            id,
            order,
        } = self;
        page.check_limit()?;

        let mut conditions = Vec::new();
        let mut args: Vec<&dyn ToSql> = Vec::new();
        if !filter.is_empty() {
            conditions.push((*filter).to_string());
        }
        if let Some(arg) = filter_arg {
            args.push(arg);
        }
        if let Some(after) = &page.after {
            let known: bool = conn
                .query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE {id} = ?1)"),
                    params![after],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            if !known {
                return Err(LedgerError::InvalidInput(format!(
                    "unknown page cursor '{after}'"
                )));
            }
            args.push(after);
            conditions.push(format!(
                "({order}) > (SELECT {order} FROM {table} WHERE {id} = ?{})",
                args.len()
            ));
        }

        let mut sql = (*select).to_string();
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(&format!(" ORDER BY {order}"));
        if let Some(limit) = page.limit {
            // One extra row tells whether another page follows.
            sql.push_str(&format!(" LIMIT {}", limit + 1));
        }

        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(args.as_slice(), map_row)
            .map_err(map_sqlite_err)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row.map_err(map_sqlite_err)?);
        }

        let mut next = None;
        if let Some(limit) = page.limit
            && items.len() > limit as usize
        {
            items.truncate(limit as usize);
            next = items.last().map(cursor_of);
        }
        Ok(Page { items, next })
    }
}
