use std::{collections::HashSet, fs::File, io::Read, path::Path};

const MAX_BYTES: u64 = 64 * 1024;
const MAX_RULES: usize = 128;
const HEADER: &str = "asset\tmember\tformat\tarchitecture";

#[derive(Debug)]
pub struct Rule {
    pub asset: String,
    pub member: Option<String>,
    pub format: String,
    pub architecture: String,
}

pub(crate) fn safe_component(part: &str) -> bool {
    if part.is_empty()
        || part.len() > 255
        || part.starts_with(' ')
        || part.ends_with([' ', '.'])
        || !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+ @".contains(&b))
    {
        return false;
    }
    let head = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(head.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(head.len() == 4
            && (head.starts_with("COM") || head.starts_with("LPT"))
            && matches!(head.as_bytes()[3], b'1'..=b'9'))
}

pub fn load(path: &Path) -> Result<Vec<Rule>, String> {
    if !path
        .symlink_metadata()
        .map_err(|e| format!("cannot stat file: {:?}", e.kind()))?
        .is_file()
    {
        return Err("manifest must be a regular file".into());
    }
    let file = File::open(path).map_err(|e| format!("cannot open file: {:?}", e.kind()))?;
    if !file
        .metadata()
        .map_err(|e| format!("cannot stat file: {:?}", e.kind()))?
        .is_file()
    {
        return Err("manifest must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read file: {:?}", e.kind()))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("manifest exceeds 64 KiB".into());
    }
    parse(std::str::from_utf8(&bytes).map_err(|_| "expected UTF-8")?)
}

fn parse(input: &str) -> Result<Vec<Rule>, String> {
    let mut lines = input.lines().enumerate();
    if lines.next().map(|(_, line)| line) != Some(HEADER) {
        return Err("expected columns: asset, member, format, architecture (tab-separated)".into());
    }
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    for (i, line) in lines {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if rules.len() == MAX_RULES {
            return Err("manifest has more than 128 rules".into());
        }
        let mut fields = line.split('\t');
        let (Some(asset), Some(member), Some(format), Some(architecture), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!(
                "line {} must have four tab-separated columns",
                i + 1
            ));
        };
        if !safe_component(asset) || (member != "-" && !member.split('/').all(safe_component)) {
            return Err(format!(
                "line {} contains an unsupported asset or member path",
                i + 1
            ));
        }
        if !matches!(format, "elf" | "pe" | "mach-o")
            || !(matches!(architecture, "x86_64" | "aarch64")
                || (format == "mach-o" && architecture == "x86_64+aarch64"))
        {
            return Err(format!(
                "line {} has an unsupported format or architecture",
                i + 1
            ));
        }
        if !seen.insert((asset.to_ascii_lowercase(), member.to_owned())) {
            return Err(format!("line {} duplicates an asset/member pair", i + 1));
        }
        rules.push(Rule {
            asset: asset.to_owned(),
            member: (member != "-").then(|| member.to_owned()),
            format: format.to_owned(),
            architecture: architecture.to_owned(),
        });
    }
    if rules.is_empty() {
        return Err("manifest has no rules".into());
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_crlf_and_nested_member() {
        let rules = parse(&format!(
            "{HEADER}\r\nmy app.zip\tbin/my-app\telf\tx86_64\r\n"
        ))
        .unwrap();
        assert_eq!(rules[0].member.as_deref(), Some("bin/my-app"));
    }

    #[test]
    fn rejects_traversal_and_duplicates() {
        assert!(parse(&format!("{HEADER}\nx.zip\t../app\telf\tx86_64")).is_err());
        assert!(parse(&format!("{HEADER}\n../x.zip\t-\telf\tx86_64")).is_err());
        assert!(
            parse(&format!(
                "{HEADER}\nx.zip\t-\telf\tx86_64\nX.ZIP\t-\telf\taarch64"
            ))
            .is_err()
        );
        assert!(parse(&format!("{HEADER}\nNUL\t-\telf\tx86_64")).is_err());
        assert!(parse(HEADER).is_err());
    }
}
