//! Suricata rule library: safe rendering, parsing, staging and Net-Blood rule
//! translations. Rule updates are staged and validated before promotion so a
//! malformed or duplicate-SID rule set can never break a running sensor.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Alert,
    Drop,
    Reject,
    Pass,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Drop => "drop",
            Self::Reject => "reject",
            Self::Pass => "pass",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "alert" => Some(Self::Alert),
            "drop" => Some(Self::Drop),
            "reject" => Some(Self::Reject),
            "pass" => Some(Self::Pass),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    EtOpen,
    Custom,
    Netblood,
}

impl Default for RuleSource {
    fn default() -> Self {
        Self::Custom
    }
}

impl RuleSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EtOpen => "et_open",
            Self::Custom => "custom",
            Self::Netblood => "netblood",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuricataRule {
    pub id: String,
    pub action: RuleAction,
    pub protocol: String,
    pub source_ip: String,
    pub source_port: String,
    pub direction: String,
    pub dest_ip: String,
    pub dest_port: String,
    pub message: String,
    pub sid: u64,
    #[serde(default = "default_rev")]
    pub rev: u64,
    #[serde(default)]
    pub classtype: String,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub source: RuleSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
}

fn default_rev() -> u64 {
    1
}
fn default_priority() -> u8 {
    2
}

fn has_unsafe_chars(value: &str, allow_semicolon: bool) -> bool {
    value.chars().any(|ch| {
        matches!(ch, '\r' | '\n' | '(' | ')' | '"' | '\\')
            || (!allow_semicolon && ch == ';')
    })
}

impl SuricataRule {
    /// Validate header/option fields to prevent rule injection when rendering.
    pub fn validate(&self) -> Result<(), String> {
        for field in [
            &self.id,
            &self.protocol,
            &self.source_ip,
            &self.source_port,
            &self.direction,
            &self.dest_ip,
            &self.dest_port,
        ] {
            if field.is_empty() || has_unsafe_chars(field, false) {
                return Err(format!("unsafe or empty rule field: '{field}'"));
            }
        }
        if self.direction != "->" && self.direction != "<>" {
            return Err(format!("invalid direction '{}'", self.direction));
        }
        if self.message.is_empty() || has_unsafe_chars(&self.message, false) {
            return Err("unsafe or empty rule message".into());
        }
        if self.sid == 0 {
            return Err("sid must be greater than zero".into());
        }
        if let Some(threshold) = &self.threshold {
            if threshold.is_empty() || has_unsafe_chars(threshold, true) {
                return Err("unsafe threshold option".into());
            }
        }
        if let Some(flow) = &self.flow {
            if flow.is_empty() || has_unsafe_chars(flow, true) {
                return Err("unsafe flow option".into());
            }
        }
        Ok(())
    }

    /// Render a single Suricata rule line.
    pub fn render(&self) -> Result<String, String> {
        self.validate()?;
        let mut options = vec![format!("msg:\"{}\"", self.message)];
        if let Some(flow) = &self.flow {
            options.push(format!("flow:{flow}"));
        }
        if let Some(threshold) = &self.threshold {
            options.push(format!("threshold:{threshold}"));
        }
        if !self.classtype.is_empty() {
            options.push(format!("classtype:{}", self.classtype));
        }
        options.push(format!("sid:{}", self.sid));
        options.push(format!("rev:{}", self.rev));
        options.push(format!("priority:{}", self.priority));
        Ok(format!(
            "{} {} {} {} {} {} {} ({})",
            self.action.as_str(),
            self.protocol,
            self.source_ip,
            self.source_port,
            self.direction,
            self.dest_ip,
            self.dest_port,
            options.join("; ")
        ))
    }
}

/// Parse a standard single-line Suricata rule into the library representation.
pub fn parse_rule_line(line: &str) -> Result<SuricataRule, String> {
    let line = line.trim();
    let open = line.find('(').ok_or("rule has no option block")?;
    let close = line.rfind(')').ok_or("rule has no closing parenthesis")?;
    if close <= open {
        return Err("invalid rule option block".into());
    }
    let header: Vec<&str> = line[..open].split_whitespace().collect();
    if header.len() != 7 {
        return Err(format!("expected 7 header fields, got {}", header.len()));
    }
    let action = RuleAction::parse(header[0]).ok_or("invalid rule action")?;
    let mut rule = SuricataRule {
        id: String::new(),
        action,
        protocol: header[1].to_string(),
        source_ip: header[2].to_string(),
        source_port: header[3].to_string(),
        direction: header[4].to_string(),
        dest_ip: header[5].to_string(),
        dest_port: header[6].to_string(),
        message: String::new(),
        sid: 0,
        rev: 1,
        classtype: String::new(),
        priority: 2,
        enabled: true,
        source: RuleSource::Custom,
        threshold: None,
        flow: None,
    };
    for part in line[open + 1..close].split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "msg" => rule.message = value.trim_matches('"').replace("\\\"", "\""),
            "sid" => rule.sid = value.parse().map_err(|_| "invalid sid")?,
            "rev" => rule.rev = value.parse().map_err(|_| "invalid rev")?,
            "priority" => rule.priority = value.parse().map_err(|_| "invalid priority")?,
            "classtype" => rule.classtype = value.to_string(),
            "threshold" => rule.threshold = Some(value.to_string()),
            "flow" => rule.flow = Some(value.to_string()),
            _ => {}
        }
    }
    if rule.sid == 0 {
        return Err("rule is missing sid".into());
    }
    rule.id = format!("NB-RULE-{}-{}", rule.source.as_str(), rule.sid);
    rule.validate()?;
    Ok(rule)
}

/// Translations of the seven Net-Blood deterministic rules into Suricata rules.
///
/// Suricata handles wire-speed rate/flag heuristics; byte-ratio and ML-driven
/// detection remain in the Net-Blood analytics plane. All translations ship as
/// `alert` (non-dropping) until an operator explicitly stages a `drop` update.
pub fn netblood_rules(action: RuleAction) -> Vec<SuricataRule> {
    let template = |id: &str,
                    msg: &str,
                    proto: &str,
                    src_port: &str,
                    dst_port: &str,
                    classtype: &str,
                    priority: u8,
                    threshold: &str,
                    flow: Option<&str>| {
        SuricataRule {
            id: id.into(),
            action,
            protocol: proto.into(),
            source_ip: "$EXTERNAL_NET".into(),
            source_port: src_port.into(),
            direction: "->".into(),
            dest_ip: "$HOME_NET".into(),
            dest_port: dst_port.into(),
            message: msg.into(),
            sid: 0,
            rev: 1,
            classtype: classtype.into(),
            priority,
            enabled: true,
            source: RuleSource::Netblood,
            threshold: Some(threshold.into()),
            flow: flow.map(str::to_string),
        }
    };
    let mut rules = vec![
        template(
            "NB-1001", "Net-Blood SYN_FLOOD", "tcp", "any", "any", "attempted-dos", 1,
            "type both, track by_src, count 50, seconds 10", None,
        ),
        template(
            "NB-1002", "Net-Blood PORT_SCAN", "tcp", "any", "any", "attempted-recon", 2,
            "type threshold, track by_src, count 20, seconds 10", Some("stateless"),
        ),
        template(
            "NB-1003", "Net-Blood DATA_EXFILTRATION", "tcp", "any", "any", "policy-violation", 2,
            "type threshold, track by_src, count 100, seconds 10", Some("established,to_server"),
        ),
        template(
            "NB-1004", "Net-Blood BRUTE_FORCE", "tcp", "any", "any", "attempted-admin", 2,
            "type threshold, track by_src, count 10, seconds 10", None,
        ),
        template(
            "NB-1005", "Net-Blood DDoS_VOLUME", "ip", "any", "any", "attempted-dos", 1,
            "type both, track by_dst, count 5000, seconds 1", None,
        ),
        template(
            "NB-1006", "Net-Blood SLOW_DOS", "tcp", "any", "any", "attempted-dos", 3,
            "type threshold, track by_src, count 5, seconds 30", Some("established,to_server"),
        ),
        template(
            "NB-1007", "Net-Blood BOTNET_BEACON", "tcp", "any", "any", "trojan-activity", 2,
            "type threshold, track by_src, count 30, seconds 10", Some("established,to_server"),
        ),
    ];
    for (index, rule) in rules.iter_mut().enumerate() {
        rule.sid = 9_001_001 + index as u64;
    }
    rules
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedUpdate {
    pub valid: bool,
    pub errors: Vec<String>,
    pub staged: Vec<SuricataRule>,
}

/// In-memory Suricata rule library supporting staged updates.
#[derive(Debug, Clone, Default)]
pub struct RuleLibrary {
    rules: Vec<SuricataRule>,
}

impl RuleLibrary {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_netblood_defaults() -> Self {
        let mut library = Self::new();
        for rule in netblood_rules(RuleAction::Alert) {
            library.add_or_update(rule).expect("built-in rules are valid");
        }
        library
    }

    pub fn rules(&self) -> &[SuricataRule] {
        &self.rules
    }

    pub fn add_or_update(&mut self, rule: SuricataRule) -> Result<(), String> {
        rule.validate()?;
        if let Some(existing) = self.rules.iter_mut().find(|existing| existing.id == rule.id) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        if let Some(rule) = self.rules.iter_mut().find(|rule| rule.id == id) {
            rule.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn set_action(&mut self, id: &str, action: RuleAction) -> bool {
        if let Some(rule) = self.rules.iter_mut().find(|rule| rule.id == id) {
            rule.action = action;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, id: &str) -> Option<SuricataRule> {
        let index = self.rules.iter().position(|rule| rule.id == id)?;
        Some(self.rules.remove(index))
    }

    /// Validate a candidate rule set before touching the active library.
    pub fn stage(&self, candidates: Vec<SuricataRule>) -> StagedUpdate {
        let mut errors = Vec::new();
        let mut seen_sids = std::collections::HashSet::new();
        let mut seen_ids = std::collections::HashSet::new();
        let existing_sids: std::collections::HashSet<u64> =
            self.rules.iter().map(|rule| rule.sid).collect();
        for rule in &candidates {
            if let Err(err) = rule.validate() {
                errors.push(format!("{}: {err}", rule.id));
            }
            if !seen_sids.insert(rule.sid) {
                errors.push(format!("{}: duplicate sid {} in staged set", rule.id, rule.sid));
            }
            if !seen_ids.insert(rule.id.clone()) {
                errors.push(format!("{}: duplicate id in staged set", rule.id));
            }
            // Overriding an existing rule by id is allowed; introducing a new
            // rule with a conflicting sid is not.
            let replaces_existing = self.rules.iter().any(|existing| existing.id == rule.id);
            if existing_sids.contains(&rule.sid) && !replaces_existing {
                errors.push(format!("{}: sid {} already active", rule.id, rule.sid));
            }
        }
        StagedUpdate {
            valid: errors.is_empty(),
            errors,
            staged: candidates,
        }
    }

    /// Promote an already-validated staged update.
    pub fn promote(&mut self, staged: &StagedUpdate) -> Result<usize, String> {
        if !staged.valid {
            return Err(format!("staged update invalid: {:?}", staged.errors));
        }
        let count = staged.staged.len();
        for rule in &staged.staged {
            self.add_or_update(rule.clone())?;
        }
        Ok(count)
    }

    /// Render all enabled rules as a Suricata `.rules` file.
    pub fn render_enabled(&self) -> Result<String, String> {
        let mut lines = Vec::new();
        for rule in self.rules.iter().filter(|rule| rule.enabled) {
            lines.push(rule.render()?);
        }
        Ok(lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netblood_rules_render_and_parse_round_trip() {
        let rules = netblood_rules(RuleAction::Alert);
        assert_eq!(rules.len(), 7);
        for rule in &rules {
            let line = rule.render().unwrap();
            let parsed = parse_rule_line(&line).unwrap();
            assert_eq!(parsed.sid, rule.sid);
            assert_eq!(parsed.message, rule.message);
            assert_eq!(parsed.action, RuleAction::Alert);
        }
    }

    #[test]
    fn rule_rendering_rejects_injection() {
        let mut rule = netblood_rules(RuleAction::Alert).remove(0);
        rule.message = "bad\"; drop ip any any -> any any (sid:1;".into();
        assert!(rule.render().is_err());
        rule.message = "safe message".into();
        rule.direction = "|".into();
        assert!(rule.render().is_err());
    }

    #[test]
    fn staged_update_validates_before_promotion() {
        let mut library = RuleLibrary::with_netblood_defaults();
        let mut bad = netblood_rules(RuleAction::Drop);
        bad.push(bad[0].clone()); // duplicate SID
        let staged = library.stage(bad);
        assert!(!staged.valid);
        assert!(library.promote(&staged).is_err());
        assert_eq!(library.render_enabled().unwrap().lines().count(), 7);

        let good = library.stage(netblood_rules(RuleAction::Drop));
        assert!(good.valid);
        assert_eq!(library.promote(&good).unwrap(), 7);
        assert!(library.render_enabled().unwrap().contains("drop tcp"));
    }
}
