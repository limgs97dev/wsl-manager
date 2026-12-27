use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use crate::models::WslConfigModel;
use crate::win32_util::{logical_cpu_count, parse_size_to_mb, total_physical_memory_mb};

#[derive(Clone)]
pub struct WslConfigService {
    path: PathBuf,
}

impl WslConfigService {
    pub fn new() -> Self {
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".to_string());
        Self {
            path: PathBuf::from(home).join(".wslconfig"),
        }
    }

    pub fn config_path_string(&self) -> String {
        self.path.to_string_lossy().to_string()
    }

    pub fn load(&self) -> (WslConfigModel, String) {
        if let Ok(raw) = fs::read_to_string(&self.path) {
            let model = Self::parse(&raw);
            return (model, raw);
        }
        let default_model = Self::default_model();
        let default_raw = Self::apply_model_to_raw("", &default_model);
        (default_model, default_raw)
    }

    pub fn default_model() -> WslConfigModel {
        let half_gb = (total_physical_memory_mb() / 1024.0 * 0.5).floor().max(2.0) as u32;
        WslConfigModel {
            memory: format!("{}GB", half_gb),
            processors: (logical_cpu_count() / 2).max(1),
            swap: "2GB".to_string(),
            auto_memory_reclaim: "gradual".to_string(),
            networking_mode: "nat".to_string(),
        }
    }

    pub fn parse(raw: &str) -> WslConfigModel {
        let mut model = Self::default_model();
        let max_cpu = logical_cpu_count();
        let mut section = String::new();

        for line in raw.replace("\r\n", "\n").lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            if section != "wsl2" && section != "experimental" {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = strip_inline_comment(v).trim();
                if section == "experimental" {
                    if key == "automemoryreclaim" {
                        let low = val.to_ascii_lowercase();
                        if matches!(low.as_str(), "disabled" | "gradual" | "dropcache") {
                            model.auto_memory_reclaim = low;
                        }
                    }
                    continue;
                }
                match key.as_str() {
                    "memory" if !val.is_empty() => model.memory = val.to_string(),
                    "processors" => {
                        if let Ok(p) = val.parse::<u32>() {
                            model.processors = p.clamp(1, max_cpu);
                        }
                    }
                    "swap" if !val.is_empty() => model.swap = val.to_string(),
                    "automemoryreclaim" => {
                        let low = val.to_ascii_lowercase();
                        if matches!(low.as_str(), "disabled" | "gradual" | "dropcache") {
                            model.auto_memory_reclaim = low;
                        }
                    }
                    "networkingmode" => {
                        let low = val.to_ascii_lowercase();
                        if matches!(low.as_str(), "nat" | "mirrored") {
                            model.networking_mode = low;
                        }
                    }
                    _ => {}
                }
            }
        }
        model
    }

    /// Updates [wsl2] keys while preserving every comment, blank line, other section, and custom user key.
    pub fn apply_model_to_raw(existing: &str, model: &WslConfigModel) -> String {
        let max_cpu = logical_cpu_count();
        let managed_order = [
            ("memory", if model.memory.trim().is_empty() { "4GB".to_string() } else { model.memory.trim().to_string() }),
            ("processors", model.processors.clamp(1, max_cpu).to_string()),
            ("swap", if model.swap.trim().is_empty() { "2GB".to_string() } else { model.swap.trim().to_string() }),
            ("autoMemoryReclaim", if model.auto_memory_reclaim.trim().is_empty() { "gradual".to_string() } else { model.auto_memory_reclaim.trim().to_string() }),
            ("networkingMode", if model.networking_mode.trim().is_empty() { "nat".to_string() } else { model.networking_mode.trim().to_string() }),
        ];

        let managed_map: HashMap<String, String> = managed_order
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        let mut lines: Vec<String> = if existing.is_empty() {
            Vec::new()
        } else {
            existing.replace("\r\n", "\n").lines().map(|l| l.to_string()).collect()
        };

        let mut updated: HashSet<String> = HashSet::new();
        let mut wsl2_header_idx: Option<usize> = None;
        let mut wsl2_end_idx = lines.len();
        let mut current_section = String::new();

        for i in 0..lines.len() {
            let trimmed = lines[i].trim().to_string();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let sec = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
                if current_section == "wsl2" && wsl2_header_idx.is_some() && wsl2_end_idx == lines.len() {
                    wsl2_end_idx = i;
                }
                current_section = sec.clone();
                if sec == "wsl2" && wsl2_header_idx.is_none() {
                    wsl2_header_idx = Some(i);
                }
                continue;
            }

            if current_section != "wsl2" || trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }

            if let Some(eq_idx) = lines[i].find('=') {
                let key_raw = lines[i][..eq_idx].trim().to_string();
                let key_low = key_raw.to_ascii_lowercase();
                if let Some(new_val) = managed_map.get(&key_low) {
                    let indent_len = lines[i].len() - lines[i].trim_start().len();
                    let indent = &lines[i][..indent_len];
                    let inline_comment = extract_inline_comment(&lines[i][eq_idx + 1..]);
                    lines[i] = if inline_comment.is_empty() {
                        format!("{}{}={}", indent, key_raw, new_val)
                    } else {
                        format!("{}{}={} {}", indent, key_raw, new_val, inline_comment)
                    };
                    updated.insert(key_low);
                }
            }
        }

        let missing: Vec<String> = managed_order
            .iter()
            .filter(|(k, _)| !updated.contains(&k.to_ascii_lowercase()))
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();

        match wsl2_header_idx {
            None => {
                if !lines.is_empty() && !lines.last().unwrap().trim().is_empty() {
                    lines.push(String::new());
                }
                lines.push("[wsl2]".to_string());
                lines.extend(missing);
            }
            Some(header_idx) if !missing.is_empty() => {
                let mut insert_at = wsl2_end_idx;
                while insert_at > header_idx + 1 && lines[insert_at - 1].trim().is_empty() {
                    insert_at -= 1;
                }
                for (offset, item) in missing.into_iter().enumerate() {
                    lines.insert(insert_at + offset, item);
                }
            }
            _ => {}
        }

        let mut out = lines.join("\r\n");
        out.push_str("\r\n");
        out
    }

    pub fn save_raw(&self, raw: &str) -> Result<WslConfigModel, String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if self.path.exists() {
            let bak = self.path.with_extension("wslconfig.bak");
            let _ = fs::copy(&self.path, bak);
        }
        let tmp = self.path.with_extension("wslconfig.tmp");
        fs::write(&tmp, raw.as_bytes()).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        Ok(Self::parse(raw))
    }

    pub fn set_networking_mode(&self, mirrored: bool) -> Result<(), String> {
        let (mut model, raw) = self.load();
        model.networking_mode = if mirrored { "mirrored" } else { "nat" }.to_string();
        let updated = Self::apply_model_to_raw(&raw, &model);
        self.save_raw(&updated)?;
        Ok(())
    }

    pub fn configured_memory_limit_mb(&self) -> f64 {
        if let Ok(raw) = fs::read_to_string(&self.path) {
            let mut section = String::new();
            for line in raw.replace("\r\n", "\n").lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                    continue;
                }
                if t.starts_with('[') && t.ends_with(']') {
                    section = t[1..t.len() - 1].trim().to_ascii_lowercase();
                    continue;
                }
                if section == "wsl2" {
                    if let Some((k, v)) = t.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("memory") {
                            if let Some(mb) = parse_size_to_mb(strip_inline_comment(v)) {
                                return mb;
                            }
                        }
                    }
                }
            }
        }
        total_physical_memory_mb() * 0.5
    }
}

fn strip_inline_comment(val: &str) -> &str {
    let h = val.find('#');
    let s = val.find(';');
    let cut = match (h, s) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    match cut {
        Some(idx) => &val[..idx],
        None => val,
    }
}

fn extract_inline_comment(val: &str) -> &str {
    let h = val.find('#');
    let s = val.find(';');
    let cut = match (h, s) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    match cut {
        Some(idx) => val[idx..].trim(),
        None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_preserves_comments_and_custom_keys() {
        let raw = "# Custom header comment\n[wsl2]\nmemory=13GB # my ram\nprocessors=8\ncustomOption=true\n\n[experimental]\nsparseVhd=true\nautoMemoryReclaim=gradual\n";
        let mut model = WslConfigService::parse(raw);
        assert_eq!(model.memory, "13GB");
        assert_eq!(model.processors, 8);
        assert_eq!(model.auto_memory_reclaim, "gradual");

        model.memory = "16GB".to_string();
        model.networking_mode = "mirrored".to_string();
        let updated = WslConfigService::apply_model_to_raw(raw, &model);
        assert!(updated.contains("# Custom header comment"));
        assert!(updated.contains("customOption=true"));
        assert!(updated.contains("[experimental]"));
        assert!(updated.contains("sparseVhd=true"));
        assert!(updated.contains("memory=16GB # my ram"));
        assert!(updated.contains("networkingMode=mirrored"));
    }
}
