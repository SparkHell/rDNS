use crate::{
    domain_trie::DomainTrie,
    resolver::{domain_glob, domain_regex, normalize_domain},
    upstream,
};
use anyhow::{Result, ensure};
use regex::{Regex, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    #[serde(skip_serializing)]
    pub use_proxy: bool,
    pub urls: [String; 2],
    pub update_hours: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            use_proxy: false,
            urls: [1, 2].map(|n| {
                format!("https://adguardteam.github.io/HostlistsRegistry/assets/filter_{n}.txt")
            }),
            update_hours: 24,
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Result<()> {
        for url in &self.urls {
            upstream::validate_https(url)?;
        }
        ensure!(
            (1..=720).contains(&self.update_hours),
            "AdGuard 更新周期需为 1..720 小时"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
struct DnsTypeConstraint {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl DnsTypeConstraint {
    fn parse(spec: &str) -> Option<Self> {
        let mut include = Vec::new();
        let mut exclude = Vec::new();
        for token in spec.split('|').map(str::trim).filter(|s| !s.is_empty()) {
            let (negated, kind) = token
                .strip_prefix('~')
                .map_or((false, token), |rest| (true, rest));
            let kind = kind.to_ascii_uppercase();
            if kind.is_empty()
                || kind.len() > 16
                || !kind.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return None;
            }
            if negated {
                exclude.push(kind);
            } else {
                include.push(kind);
            }
        }
        if include.is_empty() && exclude.is_empty() {
            return None;
        }
        include.sort();
        include.dedup();
        exclude.sort();
        exclude.dedup();
        Some(Self { include, exclude })
    }

    fn matches(&self, qtype: Option<&str>) -> bool {
        let Some(qtype) = qtype else {
            return false;
        };
        let qtype = qtype.to_ascii_uppercase();
        if !self.include.is_empty() && !self.include.iter().any(|k| k == &qtype) {
            return false;
        }
        if self.exclude.iter().any(|k| k == &qtype) {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
struct ConditionalRule {
    domain: Option<String>,
    pattern: Option<String>,
    exception: bool,
    important: bool,
    dnstype: DnsTypeConstraint,
}

struct CompiledConditionalRule {
    domain: Option<String>,
    regex: Option<Regex>,
    exception: bool,
    important: bool,
    dnstype: DnsTypeConstraint,
}

impl CompiledConditionalRule {
    fn matches(&self, name: &str, qtype: Option<&str>) -> bool {
        if !self.dnstype.matches(qtype) {
            return false;
        }
        if let Some(suffix) = &self.domain {
            return name == suffix
                || name
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'));
        }
        if let Some(regex) = &self.regex {
            return regex.is_match(name);
        }
        false
    }
}

#[derive(Default, Deserialize, Serialize)]
pub struct Rules {
    blocked: HashSet<String>,
    except: HashSet<String>,
    #[serde(default)]
    skipped: usize,
    #[serde(default)]
    block_patterns: HashSet<String>,
    #[serde(default)]
    except_patterns: HashSet<String>,
    #[serde(default)]
    important_blocked: HashSet<String>,
    #[serde(default)]
    important_except: HashSet<String>,
    #[serde(default)]
    important_block_patterns: HashSet<String>,
    #[serde(default)]
    important_except_patterns: HashSet<String>,
    #[serde(default)]
    conditional_rules: Vec<ConditionalRule>,
    #[serde(skip)]
    blocked_trie: DomainTrie,
    #[serde(skip)]
    except_trie: DomainTrie,
    #[serde(skip)]
    important_blocked_trie: DomainTrie,
    #[serde(skip)]
    important_except_trie: DomainTrie,
    #[serde(skip)]
    compiled_blocks: RegexSet,
    #[serde(skip)]
    compiled_exceptions: RegexSet,
    #[serde(skip)]
    compiled_important_blocks: RegexSet,
    #[serde(skip)]
    compiled_important_exceptions: RegexSet,
    #[serde(skip)]
    compiled_conditionals: Vec<CompiledConditionalRule>,
}

impl Rules {
    pub fn add(&mut self, bytes: &[u8]) -> Result<()> {
        let mut count = 0;
        let mut seen_conditional: HashSet<ConditionalRule> =
            self.conditional_rules.iter().cloned().collect();
        for line in std::str::from_utf8(bytes)?
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
        {
            if line.is_empty() || line.starts_with(['!', '#', '[']) {
                continue;
            }
            let (rule, exception) = line.strip_prefix("@@").map_or((line, false), |s| (s, true));
            let (base_rule, important, dnstype) = match split_modifiers(rule) {
                Some(parsed) => parsed,
                None => {
                    self.skipped += 1;
                    continue;
                }
            };

            if let Some(expression) = adguard_expression(base_rule) {
                if domain_regex(&expression).is_ok() {
                    if let Some(dnstype) = dnstype {
                        let cond = ConditionalRule {
                            domain: None,
                            pattern: Some(expression),
                            exception,
                            important,
                            dnstype,
                        };
                        if seen_conditional.insert(cond.clone()) {
                            self.conditional_rules.push(cond);
                        }
                    } else if important {
                        if exception {
                            self.important_except_patterns.insert(expression);
                        } else {
                            self.important_block_patterns.insert(expression);
                        }
                    } else if exception {
                        self.except_patterns.insert(expression);
                    } else {
                        self.block_patterns.insert(expression);
                    }
                    count += 1;
                } else {
                    self.skipped += 1;
                }
                continue;
            }

            let domain = base_rule
                .strip_prefix("||")
                .and_then(|s| s.strip_suffix('^'))
                .or_else(|| {
                    if important || dnstype.is_some() {
                        return None;
                    }
                    let mut fields = base_rule.split_ascii_whitespace();
                    matches!(fields.next()?, "0.0.0.0" | "127.0.0.1" | "::1")
                        .then(|| fields.next())
                        .flatten()
                });
            if let Some(name) = domain.filter(|s| {
                s.contains('.')
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            }) && let Ok(name) = normalize_domain(name)
            {
                if let Some(dnstype) = dnstype {
                    let cond = ConditionalRule {
                        domain: Some(name),
                        pattern: None,
                        exception,
                        important,
                        dnstype,
                    };
                    if seen_conditional.insert(cond.clone()) {
                        self.conditional_rules.push(cond);
                    }
                } else if important {
                    if exception {
                        self.important_except.insert(name);
                    } else {
                        self.important_blocked.insert(name);
                    }
                } else if exception {
                    self.except.insert(name);
                } else {
                    self.blocked.insert(name);
                }
                count += 1;
            } else {
                self.skipped += 1;
            }
        }
        ensure!(count > 0, "AdGuard 来源没有可用规则");
        Ok(())
    }

    pub fn compile(&mut self) -> Result<()> {
        self.blocked_trie = DomainTrie::default();
        self.blocked_trie
            .extend_domains(self.blocked.iter().map(String::as_str));
        self.except_trie = DomainTrie::default();
        self.except_trie
            .extend_domains(self.except.iter().map(String::as_str));
        self.important_blocked_trie = DomainTrie::default();
        self.important_blocked_trie
            .extend_domains(self.important_blocked.iter().map(String::as_str));
        self.important_except_trie = DomainTrie::default();
        self.important_except_trie
            .extend_domains(self.important_except.iter().map(String::as_str));

        self.compiled_blocks = RegexSetBuilder::new(&self.block_patterns)
            .case_insensitive(true)
            .build()?;
        self.compiled_exceptions = RegexSetBuilder::new(&self.except_patterns)
            .case_insensitive(true)
            .build()?;
        self.compiled_important_blocks = RegexSetBuilder::new(&self.important_block_patterns)
            .case_insensitive(true)
            .build()?;
        self.compiled_important_exceptions = RegexSetBuilder::new(&self.important_except_patterns)
            .case_insensitive(true)
            .build()?;

        self.compiled_conditionals = self
            .conditional_rules
            .iter()
            .filter_map(|rule| {
                let regex = match &rule.pattern {
                    Some(expr) => Some(domain_regex(expr).ok()?),
                    None => None,
                };
                Some(CompiledConditionalRule {
                    domain: rule.domain.clone(),
                    regex,
                    exception: rule.exception,
                    important: rule.important,
                    dnstype: rule.dnstype.clone(),
                })
            })
            .collect();
        Ok(())
    }

    pub fn blocks(&self, name: &str) -> bool {
        self.blocks_query(name, None)
    }

    /// Evaluates AdGuard rules with four-bucket precedence:
    /// `important_exceptions > important_blocks > exceptions > blocks`.
    pub fn blocks_query(&self, name: &str, qtype: Option<&str>) -> bool {
        let important_exc = self.important_except_trie.matches_suffix(name)
            || self.compiled_important_exceptions.is_match(name)
            || self
                .compiled_conditionals
                .iter()
                .any(|r| r.important && r.exception && r.matches(name, qtype));
        if important_exc {
            return false;
        }
        let important_blk = self.important_blocked_trie.matches_suffix(name)
            || self.compiled_important_blocks.is_match(name)
            || self
                .compiled_conditionals
                .iter()
                .any(|r| r.important && !r.exception && r.matches(name, qtype));
        if important_blk {
            return true;
        }
        let exc = self.except_trie.matches_suffix(name)
            || self.compiled_exceptions.is_match(name)
            || self
                .compiled_conditionals
                .iter()
                .any(|r| !r.important && r.exception && r.matches(name, qtype));
        if exc {
            return false;
        }
        self.blocked_trie.matches_suffix(name)
            || self.compiled_blocks.is_match(name)
            || self
                .compiled_conditionals
                .iter()
                .any(|r| !r.important && !r.exception && r.matches(name, qtype))
    }

    pub fn count(&self) -> usize {
        self.blocked.len()
            + self.block_patterns.len()
            + self.important_blocked.len()
            + self.important_block_patterns.len()
            + self
                .conditional_rules
                .iter()
                .filter(|r| !r.exception)
                .count()
    }

    pub fn exception_count(&self) -> usize {
        self.except.len()
            + self.except_patterns.len()
            + self.important_except.len()
            + self.important_except_patterns.len()
            + self
                .conditional_rules
                .iter()
                .filter(|r| r.exception)
                .count()
    }

    pub fn skipped(&self) -> usize {
        self.skipped
    }
}

/// Splits AdGuard rule modifiers after `$`, supporting `$important` and `$dnstype=...`.
/// Returns `None` if unsupported modifiers are present so the caller skips the rule.
fn split_modifiers(rule: &str) -> Option<(&str, bool, Option<DnsTypeConstraint>)> {
    // Regex rules `/.../` may contain `$` anchors inside the pattern; modifiers follow the closing `/$`.
    let (base, modifier_str) = if rule.starts_with('/') {
        if let Some(pos) = rule.rfind("/$") {
            (&rule[..=pos], Some(&rule[pos + 2..]))
        } else {
            (rule, None)
        }
    } else if let Some((base, mods)) = rule.split_once('$') {
        (base, Some(mods))
    } else {
        (rule, None)
    };
    let Some(modifier_str) = modifier_str else {
        return Some((base, false, None));
    };
    if modifier_str.is_empty() {
        return None;
    }
    let mut important = false;
    let mut dnstype: Option<DnsTypeConstraint> = None;
    for part in modifier_str.split(',').map(str::trim) {
        if part.eq_ignore_ascii_case("important") {
            important = true;
        } else if let Some(spec) = part
            .strip_prefix("dnstype=")
            .or_else(|| part.strip_prefix("DNSTYPE="))
        {
            if dnstype.is_some() {
                return None;
            }
            dnstype = Some(DnsTypeConstraint::parse(spec)?);
        } else {
            return None;
        }
    }
    Some((base, important, dnstype))
}

fn adguard_expression(rule: &str) -> Option<String> {
    if let Some(regex) = rule
        .strip_prefix('/')
        .and_then(|body| body.strip_suffix('/'))
    {
        return (!regex.is_empty() && !regex.contains('/')).then(|| regex.to_owned());
    }
    let glob = rule.strip_prefix("||")?.strip_suffix('^')?;
    if glob.contains('*')
        && glob.contains('.')
        && glob
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-*".contains(&byte))
    {
        return Some(format!(r"(?:\A|\.){}\z", domain_glob(glob)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adguard_four_bucket_precedence_and_dnstype() -> Result<()> {
        let mut rules = Rules::default();
        rules.add(
            br#"
            ||ads.example.com^
            @@||ok.ads.example.com^
            ||force.ok.ads.example.com^$important
            @@||super.force.ok.ads.example.com^$important
            ||https-only.example.org^$dnstype=HTTPS|SVCB
            ||no-a.example.org^$dnstype=~A
            ||unsupported.example.net^$client=1.2.3.4
            "#,
        )?;
        rules.compile()?;

        assert!(rules.blocks("ads.example.com"));
        assert!(!rules.blocks("ok.ads.example.com"));
        assert!(rules.blocks("force.ok.ads.example.com"));
        assert!(!rules.blocks("super.force.ok.ads.example.com"));

        assert!(rules.blocks_query("https-only.example.org", Some("HTTPS")));
        assert!(rules.blocks_query("https-only.example.org", Some("SVCB")));
        assert!(!rules.blocks_query("https-only.example.org", Some("A")));

        assert!(!rules.blocks_query("no-a.example.org", Some("A")));
        assert!(rules.blocks_query("no-a.example.org", Some("AAAA")));
        assert_eq!(rules.skipped(), 1);
        Ok(())
    }
}
