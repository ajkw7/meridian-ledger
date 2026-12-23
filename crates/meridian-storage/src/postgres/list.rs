use meridian_core::LedgerError;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_postgres::{PgConnection, PgRow, Postgres};

use super::map_pg_err;
use crate::page::{Page, PageRequest};

/// The PostgreSQL counterpart of [`crate::page::ListQuery`], with the same rules. Everything but
/// `filter_arg` is trusted SQL.
pub(super) struct PgListQuery<'a> {
    /// `SELECT ... FROM ...`, without a `WHERE`.
    pub select: &'a str,
    /// Condition every item meets, or empty. `$1` stands for `filter_arg`.
    pub filter: &'a str,
    pub filter_arg: Option<&'a str>,
    /// The listed table, with its alias if `select` uses one.
    pub table: &'a str,
    /// Text expression whose value identifies an item and serves as its cursor.
    pub id: &'a str,
    /// Columns to sort by. Together they must be unique, or pages could skip items.
    pub order: &'a str,
}

impl PgListQuery<'_> {
    pub async fn fetch<T>(
        &self,
        conn: &mut PgConnection,
        page: &PageRequest,
        map_row: fn(&PgRow) -> Result<T, LedgerError>,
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
        let mut args: Vec<&str> = Vec::new();
        if !filter.is_empty() {
            conditions.push((*filter).to_string());
        }
        args.extend(filter_arg);
        if let Some(after) = page.after.as_deref() {
            let known: bool = query_scalar(&format!(
                "SELECT EXISTS(SELECT 1 FROM {table} WHERE {id} = $1)"
            ))
            .bind(after)
            .fetch_one(&mut *conn)
            .await
            .map_err(map_pg_err)?;
            if !known {
                return Err(LedgerError::InvalidInput(format!(
                    "unknown page cursor '{after}'"
                )));
            }
            args.push(after);
            conditions.push(format!(
                "({order}) > (SELECT {order} FROM {table} WHERE {id} = ${})",
                args.len()
            ));
        }

        let mut sql = (*select).to_string();
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(&format!(" ORDER BY {order}"));
        if page.limit.is_some() {
            sql.push_str(&format!(" LIMIT ${}", args.len() + 1));
        }

        let mut list = query::<Postgres>(&sql);
        for arg in args {
            list = list.bind(arg);
        }
        if let Some(limit) = page.limit {
            // One extra row tells whether another page follows.
            list = list.bind(i64::from(limit) + 1);
        }
        let rows = list.fetch_all(conn).await.map_err(map_pg_err)?;
        let mut items = rows.iter().map(map_row).collect::<Result<Vec<T>, _>>()?;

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
