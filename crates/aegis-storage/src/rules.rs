//! Persistence for firewall rules, anomaly alerts, and settings.

use aegis_types::{
    AegisSettings, AnomalyAlert, Direction, FirewallRule, FirewallRuleTarget, RuleAction,
};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{enum_from_row, enum_from_text, enum_to_text, from_db, now_ms, to_db, AegisStore};

const SETTINGS_KEY: &str = "aegis_settings";

impl AegisStore {
    /// Inserts a rule or replaces the stored one with the same id.
    pub fn save_rule(&self, rule: &FirewallRule) -> Result<()> {
        write_rule(&self.conn(), rule)
    }

    /// Saves atomically how the list of rules changed.
    pub fn save_rule_changes(&self, before: &[FirewallRule], after: &[FirewallRule]) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for rule in after.iter().filter(|rule| !before.contains(rule)) {
            write_rule(&tx, rule)?;
        }
        for rule in before {
            if !after.iter().any(|kept| kept.id == rule.id) {
                tx.execute("DELETE FROM firewall_rules WHERE id = ?1", [&rule.id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns `false` if no such rule exists.
    pub fn delete_rule(&self, rule_id: &str) -> Result<bool> {
        let sql = "DELETE FROM firewall_rules WHERE id = ?1";
        Ok(self.conn().execute(sql, [rule_id])? > 0)
    }

    pub fn add_rule_hits(&self, rule_id: &str, hits: u64) -> Result<()> {
        self.conn().execute(
            "UPDATE firewall_rules SET hit_count = hit_count + ?2 WHERE id = ?1",
            params![rule_id, to_db(hits)],
        )?;
        Ok(())
    }

    /// All rules, highest priority first.
    pub fn list_rules(&self) -> Result<Vec<FirewallRule>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare_cached("SELECT * FROM firewall_rules ORDER BY priority DESC, created_at_ms")?;
        let rules = stmt.query_map([], rule_from_row)?;
        Ok(rules.collect::<rusqlite::Result<_>>()?)
    }

    pub fn insert_anomaly(&self, alert: &AnomalyAlert) -> Result<()> {
        self.conn().execute(
            "INSERT OR REPLACE INTO anomaly_alerts VALUES
                (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                alert.id,
                enum_to_text(&alert.kind)?,
                enum_to_text(&alert.severity)?,
                alert.title,
                alert.description,
                alert.app_name,
                alert.exe_path,
                alert.remote_ip,
                alert.domain,
                alert.country_code,
                alert.timestamp_ms,
                alert.acknowledged,
            ],
        )?;
        Ok(())
    }

    /// Newest alerts first.
    pub fn list_anomalies(
        &self,
        limit: u32,
        unacknowledged_only: bool,
    ) -> Result<Vec<AnomalyAlert>> {
        self.query_anomalies(limit, 0, unacknowledged_only)
    }

    /// Like [`Self::list_anomalies`], from the `offset`th alert on.
    pub fn query_anomalies(
        &self,
        limit: u32,
        offset: u32,
        unacknowledged_only: bool,
    ) -> Result<Vec<AnomalyAlert>> {
        let filter = if unacknowledged_only {
            "WHERE acknowledged = 0"
        } else {
            ""
        };
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT * FROM anomaly_alerts {filter}
             ORDER BY timestamp_ms DESC, id LIMIT ?1 OFFSET ?2"
        ))?;
        let alerts = stmt.query_map([limit, offset], anomaly_from_row)?;
        Ok(alerts.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns `false` if no such alert exists.
    pub fn acknowledge_anomaly(&self, alert_id: &str) -> Result<bool> {
        let sql = "UPDATE anomaly_alerts SET acknowledged = 1 WHERE id = ?1";
        Ok(self.conn().execute(sql, [alert_id])? > 0)
    }

    /// Stored settings, or the defaults if none were saved yet.
    pub fn load_settings(&self) -> Result<AegisSettings> {
        let json: Option<String> = self
            .conn()
            .query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                [SETTINGS_KEY],
                |row| row.get(0),
            )
            .optional()?;
        Ok(match json {
            Some(json) => serde_json::from_str(&json)?,
            None => AegisSettings::default(),
        })
    }

    pub fn save_settings(&self, settings: &AegisSettings) -> Result<()> {
        self.conn().execute(
            "INSERT OR REPLACE INTO settings VALUES (?1, ?2)",
            params![SETTINGS_KEY, serde_json::to_string(settings)?],
        )?;
        Ok(())
    }
}

/// What the firewall does with an app's outbound traffic as a whole: the action of its strongest
/// rule without a narrower condition, or the default action.
///
/// Rules for inbound traffic only say nothing about that. While the firewall is switched off,
/// everything is allowed. This is the policy; whether Windows enforces it is another matter. The precedence is that of `aegis-firewall`: at equal priority saved
/// rules beat session rules, block beats allow, and ask ranks last.
pub fn app_firewall_status(
    exe_path: &str,
    settings: &AegisSettings,
    saved_rules: &[FirewallRule],
    session_rules: &[FirewallRule],
) -> RuleAction {
    if !settings.firewall_enabled {
        return RuleAction::Allow;
    }
    let default = match settings.default_outbound_action {
        RuleAction::Allow if settings.ask_to_connect_enabled => RuleAction::Ask,
        action => action,
    };
    let now = now_ms();
    let saved = saved_rules.iter().map(|rule| (rule, true));
    let session = session_rules.iter().map(|rule| (rule, false));
    saved
        .chain(session)
        .filter(|(rule, _)| {
            let t = &rule.target;
            rule.enabled
                && rule.expires_at_ms.is_none_or(|expiry| expiry > now)
                && t.exe_path
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case(exe_path))
                && t.remote_ip.is_none()
                && t.remote_cidr.is_none()
                && t.domain.is_none()
                && t.remote_port.is_none()
                && t.protocol.is_none()
                && t.direction != Some(Direction::Inbound)
        })
        .max_by_key(|(rule, saved)| {
            let action = rule.action;
            (
                rule.priority,
                action != RuleAction::Ask,
                *saved,
                action == RuleAction::Block,
            )
        })
        .map_or(default, |(rule, _)| rule.action)
}

fn write_rule(conn: &Connection, rule: &FirewallRule) -> Result<()> {
    let target = &rule.target;
    conn.execute(
        "INSERT OR REPLACE INTO firewall_rules VALUES
            (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            rule.id,
            rule.name,
            rule.enabled,
            enum_to_text(&rule.action)?,
            target.exe_path,
            target.remote_ip,
            target.remote_cidr,
            target.domain,
            target.remote_port,
            target.protocol.as_ref().map(enum_to_text).transpose()?,
            target.direction.as_ref().map(enum_to_text).transpose()?,
            rule.priority,
            rule.notes,
            to_db(rule.hit_count),
            rule.created_at_ms,
            rule.expires_at_ms,
        ],
    )?;
    Ok(())
}

fn rule_from_row(row: &Row) -> rusqlite::Result<FirewallRule> {
    let protocol: Option<String> = row.get(9)?;
    let direction: Option<String> = row.get(10)?;
    Ok(FirewallRule {
        id: row.get(0)?,
        name: row.get(1)?,
        enabled: row.get(2)?,
        action: enum_from_row(row, 3)?,
        target: FirewallRuleTarget {
            exe_path: row.get(4)?,
            remote_ip: row.get(5)?,
            remote_cidr: row.get(6)?,
            domain: row.get(7)?,
            remote_port: row.get(8)?,
            protocol: protocol.map(|text| enum_from_text(9, text)).transpose()?,
            direction: direction.map(|text| enum_from_text(10, text)).transpose()?,
        },
        priority: row.get(11)?,
        notes: row.get(12)?,
        hit_count: from_db(row.get(13)?),
        created_at_ms: row.get(14)?,
        expires_at_ms: row.get(15)?,
    })
}

pub(crate) fn anomaly_from_row(row: &Row) -> rusqlite::Result<AnomalyAlert> {
    Ok(AnomalyAlert {
        id: row.get(0)?,
        kind: enum_from_row(row, 1)?,
        severity: enum_from_row(row, 2)?,
        title: row.get(3)?,
        description: row.get(4)?,
        app_name: row.get(5)?,
        exe_path: row.get(6)?,
        remote_ip: row.get(7)?,
        domain: row.get(8)?,
        country_code: row.get(9)?,
        timestamp_ms: row.get(10)?,
        acknowledged: row.get(11)?,
    })
}
