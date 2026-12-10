//! Round-trip loss classification under the documented transformation map.
//!
//! Every source element is PRESERVED, TRANSFORMED_WITH_MAP or LOST; inserted
//! target elements absent from the source are also LOST. Any LOST fails I-16.
//! The admitted map is per-line whitespace folding plus case folding for
//! character, transition and scene_heading kinds only; dual side and section
//! depth must match exactly. Case folding uses Unicode lowercase mapping:
//! where full Unicode case folding would differ (for example sharp s), the
//! comparison conservatively reports LOST instead of silently admitting.
//! Alignment follows the oracle's longest-matching-block opcode semantics
//! with autojunk disabled.

use crate::gates::fountain::{Dual, Kind, ParsedScript, SpannedElement};
use crate::gates::report::{Finding, Status};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    Preserved,
    TransformedWithMap,
    Lost,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Classification::Preserved => "PRESERVED",
            Classification::TransformedWithMap => "TRANSFORMED_WITH_MAP",
            Classification::Lost => "LOST",
        }
    }
}

type Key = (Kind, String, Option<Dual>, u32);

fn exact_key(element: &SpannedElement) -> Key {
    (
        element.kind,
        element.text.clone(),
        element.dual,
        element.depth,
    )
}

fn fold_whitespace(line: &str) -> String {
    let mut out = String::new();
    let mut in_run = false;
    for c in line.chars() {
        if c == ' ' || c == '\t' {
            if !in_run {
                out.push(' ');
                in_run = true;
            }
        } else {
            out.push(c);
            in_run = false;
        }
    }
    out
}

fn mapped_key(element: &SpannedElement) -> Key {
    let text = element
        .text
        .split('\n')
        .map(|line| fold_whitespace(line.trim()))
        .collect::<Vec<_>>()
        .join("\n");
    let text = if matches!(
        element.kind,
        Kind::Character | Kind::Transition | Kind::SceneHeading
    ) {
        text.to_lowercase()
    } else {
        text
    };
    (element.kind, text, element.dual, element.depth)
}

struct Matcher<'a> {
    a: &'a [Key],
    b: &'a [Key],
    b2j: HashMap<&'a Key, Vec<usize>>,
}

impl<'a> Matcher<'a> {
    fn new(a: &'a [Key], b: &'a [Key]) -> Self {
        let mut b2j: HashMap<&'a Key, Vec<usize>> = HashMap::new();
        for (j, key) in b.iter().enumerate() {
            b2j.entry(key).or_default().push(j);
        }
        Matcher { a, b, b2j }
    }

    fn find_longest_match(
        &self,
        alo: usize,
        ahi: usize,
        blo: usize,
        bhi: usize,
    ) -> (usize, usize, usize) {
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0);
        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut newj2len = HashMap::new();
            if let Some(js) = self.b2j.get(&self.a[i]) {
                for &j in js {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = j2len.get(&(j.wrapping_sub(1))).copied().unwrap_or(0) + 1;
                    newj2len.insert(j, k);
                    if k > bestsize {
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            j2len = newj2len;
        }
        while besti > alo && bestj > blo && self.a[besti - 1] == self.b[bestj - 1] {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        while besti + bestsize < ahi
            && bestj + bestsize < bhi
            && self.a[besti + bestsize] == self.b[bestj + bestsize]
        {
            bestsize += 1;
        }
        (besti, bestj, bestsize)
    }

    fn matching_blocks(&self) -> Vec<(usize, usize, usize)> {
        let n = self.a.len();
        let m = self.b.len();
        let mut queue = vec![(0usize, n, 0usize, m)];
        let mut matches = Vec::new();
        while let Some((alo, ahi, blo, bhi)) = queue.pop() {
            let (i, j, k) = self.find_longest_match(alo, ahi, blo, bhi);
            if k > 0 {
                matches.push((i, j, k));
                queue.push((alo, i, blo, j));
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
        matches.sort_unstable();
        let mut merged: Vec<(usize, usize, usize)> = Vec::new();
        let (mut i1, mut j1, mut k1) = (0usize, 0usize, 0usize);
        for (i2, j2, k2) in matches {
            if i1 + k1 == i2 && j1 + k1 == j2 {
                k1 += k2;
            } else {
                if k1 > 0 {
                    merged.push((i1, j1, k1));
                }
                i1 = i2;
                j1 = j2;
                k1 = k2;
            }
        }
        if k1 > 0 {
            merged.push((i1, j1, k1));
        }
        merged.push((n, m, 0));
        merged
    }

    fn opcodes(&self) -> Vec<(&'static str, usize, usize, usize, usize)> {
        let mut i = 0usize;
        let mut j = 0usize;
        let mut out = Vec::new();
        for (ai, bj, size) in self.matching_blocks() {
            let tag = match (i < ai, j < bj) {
                (true, true) => "replace",
                (true, false) => "delete",
                (false, true) => "insert",
                (false, false) => "",
            };
            if !tag.is_empty() {
                out.push((tag, i, ai, j, bj));
            }
            if size > 0 {
                out.push(("equal", ai, ai + size, bj, bj + size));
            }
            i = ai + size;
            j = bj + size;
        }
        out
    }
}

pub fn classify_roundtrip(
    source: &ParsedScript,
    target: &ParsedScript,
) -> Vec<(Classification, SpannedElement)> {
    let a: Vec<Key> = source.elements.iter().map(exact_key).collect();
    let b: Vec<Key> = target.elements.iter().map(exact_key).collect();
    if a == b {
        return source.elements.iter().cloned()
            .map(|element| (Classification::Preserved, element)).collect();
    }
    let matcher = Matcher::new(&a, &b);
    let mut result = Vec::new();
    for (tag, i1, i2, j1, j2) in matcher.opcodes() {
        match tag {
            "equal" => {
                for element in &source.elements[i1..i2] {
                    result.push((Classification::Preserved, element.clone()));
                }
            }
            "delete" => {
                for element in &source.elements[i1..i2] {
                    result.push((Classification::Lost, element.clone()));
                }
            }
            "insert" => {
                for element in &target.elements[j1..j2] {
                    result.push((Classification::Lost, element.clone()));
                }
            }
            _ => {
                let width = (i2 - i1).max(j2 - j1);
                for offset in 0..width {
                    let src = source.elements.get(i1 + offset).filter(|_| i1 + offset < i2);
                    let dst = target.elements.get(j1 + offset).filter(|_| j1 + offset < j2);
                    match (src, dst) {
                        (Some(s), Some(d)) if mapped_key(s) == mapped_key(d) => {
                            result.push((Classification::TransformedWithMap, s.clone()));
                        }
                        _ => {
                            if let Some(s) = src {
                                result.push((Classification::Lost, s.clone()));
                            }
                            if let Some(d) = dst {
                                result.push((Classification::Lost, d.clone()));
                            }
                        }
                    }
                }
            }
        }
    }
    result
}

pub fn check_roundtrip(source: &ParsedScript, target: &ParsedScript) -> Vec<Finding> {
    let pairs = classify_roundtrip(source, target);
    let mut preserved = 0usize;
    let mut transformed = 0usize;
    let mut lost = 0usize;
    let mut lost_spans = Vec::new();
    for (classification, element) in &pairs {
        match classification {
            Classification::Preserved => preserved += 1,
            Classification::TransformedWithMap => transformed += 1,
            Classification::Lost => {
                lost += 1;
                lost_spans.push(format!("{}:{}", element.kind.as_str(), element.span_id()));
            }
        }
    }
    let summary = format!(
        "round-trip counts PRESERVED={preserved} TRANSFORMED_WITH_MAP={transformed} LOST={lost}"
    );
    let finding = if lost > 0 {
        Finding {
            rule: "I-16".to_string(),
            status: Status::Fail,
            evidence: lost_spans.into_iter().take(20).collect(),
            message: format!("Silent interchange loss is forbidden; {summary}"),
        }
    } else {
        Finding {
            rule: "I-16".to_string(),
            status: Status::Pass,
            evidence: vec![format!("elements={}", pairs.len())],
            message: format!("No silent loss under the documented transformation map; {summary}"),
        }
    };
    vec![finding]
}
