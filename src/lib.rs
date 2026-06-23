use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatternRule {
    pub name: String,
    pub regex: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MonitorConfig {
    pub patterns: Vec<PatternRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchEvent {
    pub rule: String,
    pub severity: String,
    pub line: String,
    pub line_number: usize,
}

pub struct Matcher {
    rules: Vec<(PatternRule, Regex)>,
}

impl Matcher {
    pub fn from_config(config: &MonitorConfig) -> Result<Self, String> {
        let mut rules = Vec::new();
        for rule in &config.patterns {
            let compiled = Regex::new(&rule.regex).map_err(|e| {
                format!("invalid regex for rule '{}': {}", rule.name, e)
            })?;
            rules.push((rule.clone(), compiled));
        }
        Ok(Self { rules })
    }

    pub fn scan_line(&self, line: &str, line_number: usize) -> Vec<MatchEvent> {
        let mut events = Vec::new();
        for (rule, regex) in &self.rules {
            if regex.is_match(line) {
                events.push(MatchEvent {
                    rule: rule.name.clone(),
                    severity: rule.severity.clone(),
                    line: line.to_string(),
                    line_number,
                });
            }
        }
        events
    }
}

pub fn scan_content(content: &str, matcher: &Matcher) -> Vec<MatchEvent> {
    let mut events = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        events.extend(matcher.scan_line(line, idx + 1));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> MonitorConfig {
        MonitorConfig {
            patterns: vec![
                PatternRule {
                    name: "failed_login".into(),
                    regex: r"Failed password for".into(),
                    severity: "high".into(),
                },
                PatternRule {
                    name: "sudo".into(),
                    regex: r"sudo:.*COMMAND=".into(),
                    severity: "medium".into(),
                },
            ],
        }
    }

    #[test]
    fn detects_failed_login() {
        let matcher = Matcher::from_config(&sample_config()).unwrap();
        let events = matcher.scan_line("Failed password for invalid user root", 1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].rule, "failed_login");
    }

    #[test]
    fn scan_content_counts_lines() {
        let matcher = Matcher::from_config(&sample_config()).unwrap();
        let content = "ok line\nFailed password for user alice\n";
        let events = scan_content(content, &matcher);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].line_number, 2);
    }
}
