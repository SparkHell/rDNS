use std::collections::HashMap;

const INLINE_THRESHOLD: usize = 8;

#[derive(Debug, Default)]
enum Children {
    #[default]
    Empty,
    Inline(Vec<(Box<str>, u32)>),
    Map(HashMap<Box<str>, u32>),
}

impl Children {
    #[inline]
    fn get(&self, label: &str) -> Option<u32> {
        match self {
            Self::Empty => None,
            Self::Inline(items) => items
                .iter()
                .find_map(|(k, v)| (k.as_ref() == label).then_some(*v)),
            Self::Map(map) => map.get(label).copied(),
        }
    }

    fn insert(&mut self, label: Box<str>, idx: u32) {
        match self {
            Self::Empty => {
                *self = Self::Inline(vec![(label, idx)]);
            }
            Self::Inline(items) => {
                if items.len() < INLINE_THRESHOLD {
                    items.push((label, idx));
                } else {
                    let mut map = HashMap::with_capacity(items.len() + 4);
                    for (k, v) in items.drain(..) {
                        map.insert(k, v);
                    }
                    map.insert(label, idx);
                    *self = Self::Map(map);
                }
            }
            Self::Map(map) => {
                map.insert(label, idx);
            }
        }
    }
}

#[derive(Debug, Default)]
struct TrieNode {
    terminal: bool,
    children: Children,
}

/// Compact arena-backed reversed-label domain suffix trie.
///
/// Labels are stored from TLD to leftmost label (`com -> example -> www`) in a
/// flat `Vec`, using inline small vectors for low-fanout nodes and promoting to
/// `HashMap` only on high-fanout nodes (such as root or `.com`).
#[derive(Debug)]
pub struct DomainTrie {
    nodes: Vec<TrieNode>,
    count: usize,
}

impl Default for DomainTrie {
    fn default() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
            count: 0,
        }
    }
}

impl DomainTrie {
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.count
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Inserts a normalized lowercase domain (without trailing dot) as a suffix rule.
    /// Returns `true` if the domain was not already present.
    pub fn insert(&mut self, domain: &str) -> bool {
        let trimmed = domain.trim_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let mut cursor = 0u32;
        for label in trimmed.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            let next = if let Some(next) = self.nodes[cursor as usize].children.get(label) {
                next
            } else {
                let idx = self.nodes.len() as u32;
                self.nodes.push(TrieNode::default());
                self.nodes[cursor as usize]
                    .children
                    .insert(label.to_owned().into_boxed_str(), idx);
                idx
            };
            cursor = next;
        }
        let node = &mut self.nodes[cursor as usize];
        if !node.terminal {
            node.terminal = true;
            self.count += 1;
            true
        } else {
            false
        }
    }

    pub fn extend_domains<'a>(&mut self, iter: impl IntoIterator<Item = &'a str>) {
        for domain in iter {
            self.insert(domain);
        }
    }

    /// Returns `true` if `domain` equals or is a subdomain of any inserted suffix.
    #[inline]
    pub fn matches_suffix(&self, domain: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let mut cursor = 0u32;
        for label in domain.trim_end_matches('.').rsplit('.') {
            if label.is_empty() {
                continue;
            }
            let Some(next) = self.nodes[cursor as usize].children.get(label) else {
                return false;
            };
            cursor = next;
            if self.nodes[cursor as usize].terminal {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `domain` is a strict subdomain (`*.suffix`) of any inserted suffix.
    #[inline]
    pub fn matches_strict_subdomain(&self, domain: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let Some((_, parent)) = domain.trim_end_matches('.').split_once('.') else {
            return false;
        };
        self.matches_suffix(parent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_and_strict_subdomain_matching() {
        let mut trie = DomainTrie::default();
        assert!(trie.is_empty());
        assert!(trie.insert("example.com"));
        assert!(!trie.insert("example.com"));
        assert!(trie.insert("a.b.org"));
        assert_eq!(trie.len(), 2);

        assert!(trie.matches_suffix("example.com"));
        assert!(trie.matches_suffix("www.example.com"));
        assert!(trie.matches_suffix("deep.sub.example.com"));
        assert!(!trie.matches_suffix("notexample.com"));
        assert!(!trie.matches_suffix("com"));

        assert!(!trie.matches_strict_subdomain("example.com"));
        assert!(trie.matches_strict_subdomain("www.example.com"));
        assert!(trie.matches_strict_subdomain("x.y.a.b.org"));
        assert!(!trie.matches_strict_subdomain("a.b.org"));
    }

    #[test]
    fn promotes_inline_children_to_hashmap() {
        let mut trie = DomainTrie::default();
        for i in 0..32 {
            trie.insert(&format!("s{i}.com"));
        }
        assert_eq!(trie.len(), 32);
        for i in 0..32 {
            assert!(trie.matches_suffix(&format!("www.s{i}.com")));
        }
        assert!(!trie.matches_suffix("www.s99.com"));
    }
}
